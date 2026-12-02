// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use super::pagetable::PTEntryFlags;
use crate::address::{Address, PhysAddr, VirtAddr};
use crate::cpu::IrqGuard;
use crate::cpu::smp::this_cpu_shared;
use crate::cpu::tlb::flush_tlb_global_percpu_page;
use crate::error::SvsmError;
use crate::mm::pagetable::with_pgtable_mut;
use crate::mm::{
    PERCPU_TEMP_SLOTS_2M, PERCPU_TEMP_SLOTS_4K, SVSM_PERCPU_TEMP_BASE_2M, SVSM_PERCPU_TEMP_BASE_4K,
};
use crate::types::{PAGE_SIZE, PageSize};
use crate::utils::MemoryRegion;
use core::marker::PhantomData;
use core::mem;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
use zerocopy::FromBytes;

percpu! {
    static SLOTS_4K: [AtomicBool; PERCPU_TEMP_SLOTS_4K] =
        [const { AtomicBool::new(false) }; PERCPU_TEMP_SLOTS_4K];
    static SLOTS_2M: [AtomicBool; PERCPU_TEMP_SLOTS_2M] =
        [const { AtomicBool::new(false) }; PERCPU_TEMP_SLOTS_2M];
}

fn with_slots<R>(page_size: PageSize, f: impl FnOnce(&[AtomicBool]) -> R) -> R {
    match page_size {
        PageSize::Regular => SLOTS_4K.with(|slots| f(slots)),
        PageSize::Huge => SLOTS_2M.with(|slots| f(slots)),
    }
}

fn slot_address(cpu_index: usize, page_size: PageSize, slot: usize) -> VirtAddr {
    let (base, slots_per_cpu) = match page_size {
        PageSize::Regular => (SVSM_PERCPU_TEMP_BASE_4K, PERCPU_TEMP_SLOTS_4K),
        PageSize::Huge => (SVSM_PERCPU_TEMP_BASE_2M, PERCPU_TEMP_SLOTS_2M),
    };
    base + (cpu_index * slots_per_cpu + slot) * 2 * usize::from(page_size)
}

pub(crate) fn has_percpu_mappings() -> bool {
    let any_claimed = |slots: &[AtomicBool]| slots.iter().any(|slot| slot.load(Ordering::Relaxed));
    with_slots(PageSize::Regular, any_claimed) || with_slots(PageSize::Huge, any_claimed)
}

/// A temporary page mapping owned by the current CPU.
///
/// The mapping must be dropped before scheduling or blocking.
#[derive(Debug)]
#[must_use = "if unused the mapping will immediately be unmapped"]
pub struct PerCPUPageMappingGuard {
    vaddr: VirtAddr,
    phys_base: PhysAddr,
    page_size: PageSize,
    slot: usize,
    _cpu_local: PhantomData<*const ()>,
}

impl PerCPUPageMappingGuard {
    /// Temporarily maps one private physical page of the requested size.
    pub(crate) fn create(paddr: PhysAddr, page_size: PageSize) -> Result<Self, SvsmError> {
        let len = usize::from(page_size);
        if !paddr.is_aligned(len) || paddr.checked_add(len).is_none() {
            return Err(SvsmError::InvalidAddress);
        }

        // Serialize page-table edits with interrupt handlers on this CPU.
        let _irq = IrqGuard::new();
        let slot = with_slots(page_size, |slots| {
            slots
                .iter()
                .position(|slot| !slot.swap(true, Ordering::Relaxed))
        })
        .ok_or(SvsmError::Mem)?;
        let vaddr = slot_address(this_cpu_shared().cpu_index(), page_size, slot);
        let flags = PTEntryFlags::data();
        let result = with_pgtable_mut(|pg| match page_size {
            PageSize::Regular => pg.map_4k(vaddr, paddr, flags, false),
            PageSize::Huge => pg.map_2m(vaddr, paddr, flags, false),
        });
        if let Err(err) = result {
            with_slots(page_size, |slots| {
                slots[slot].store(false, Ordering::Relaxed)
            });
            return Err(err);
        }

        Ok(Self {
            vaddr,
            phys_base: paddr,
            page_size,
            slot,
            _cpu_local: PhantomData,
        })
    }

    /// Temporarily maps one private 4 KiB page.
    pub fn create_4k(paddr: PhysAddr) -> Result<Self, SvsmError> {
        Self::create(paddr, PageSize::Regular)
    }

    /// Temporarily maps one private 2 MiB page.
    pub fn create_2m(paddr: PhysAddr) -> Result<Self, SvsmError> {
        Self::create(paddr, PageSize::Huge)
    }

    /// Returns the virtual address associated with the guard.
    pub fn virt_addr(&self) -> VirtAddr {
        self.vaddr
    }

    /// Returns the physical base address of the mapped region.
    pub const fn phys_base(&self) -> PhysAddr {
        self.phys_base
    }

    /// Returns the physical address region mapped by this guard
    pub fn phys_region(&self) -> MemoryRegion<PhysAddr> {
        MemoryRegion::new(self.phys_base, usize::from(self.page_size))
    }
}

impl Drop for PerCPUPageMappingGuard {
    fn drop(&mut self) {
        let _irq = IrqGuard::new();
        with_pgtable_mut(|pg| match self.page_size {
            PageSize::Regular => pg.unmap_4k(self.vaddr),
            PageSize::Huge => pg.unmap_2m(self.vaddr),
        });
        flush_tlb_global_percpu_page(self.vaddr, self.page_size);
        with_slots(self.page_size, |slots| {
            slots[self.slot].store(false, Ordering::Relaxed);
        });
    }
}

/// Describes a per-CPU mapping of type `T`.  This object has a lifetime that
/// ensures that references to the mapped object cannot outlive the
/// underlying mapping.
#[derive(Debug)]
pub struct PerCPUMapping<T> {
    mapping: PerCPUPageMappingGuard,
    offset: usize,
    phantom: PhantomData<T>,
}

impl<T> PerCPUMapping<T> {
    /// Creates a new mapping of type `T` to the specified physical address
    /// using 4 KB page mappings.
    /// # Safety
    /// The caller must guarantee that the physical address is valid and that
    /// references to the mapped object are used only on the creating CPU.
    pub unsafe fn create(paddr: PhysAddr) -> Result<Self, SvsmError> {
        let offset = paddr.bits() & (PAGE_SIZE - 1);
        let align = mem::align_of::<T>();
        if align > PAGE_SIZE || !paddr.is_aligned(align) || mem::size_of::<T>() > PAGE_SIZE - offset
        {
            return Err(SvsmError::InvalidAddress);
        }
        let mapping = PerCPUPageMappingGuard::create_4k(paddr.page_align())?;
        Ok(Self {
            mapping,
            offset,
            phantom: PhantomData,
        })
    }

    pub fn virt_addr(&self) -> VirtAddr {
        self.mapping.virt_addr() + self.offset
    }
}

impl<T: Sync + FromBytes> AsRef<T> for PerCPUMapping<T> {
    fn as_ref(&self) -> &T {
        let addr = self.mapping.virt_addr() + self.offset;
        // SAFETY: the mapping is known to be unique and valid by the
        // construction of the `PerCPUPageMappingGuard`, and is known to be
        // aligned by the construction of the `PerCPUMapping`.
        unsafe { &*addr.as_ptr::<T>() }
    }
}

impl<T: Sync + FromBytes> AsMut<T> for PerCPUMapping<T> {
    fn as_mut(&mut self) -> &mut T {
        let addr = self.mapping.virt_addr() + self.offset;
        // SAFETY: the mapping is known to be unique and valid by the
        // construction of the `PerCPUPageMappingGuard`, and is known to be
        // aligned by the construction of the `PerCPUMapping`.
        unsafe { &mut *addr.as_mut_ptr::<T>() }
    }
}

impl<T: Sync + FromBytes> Deref for PerCPUMapping<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.as_ref()
    }
}

impl<T: Sync + FromBytes> DerefMut for PerCPUMapping<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.as_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::cpuset::MAX_CPUS;
    use crate::mm::{SVSM_PERCPU_TEMP_SIZE_2M, SVSM_PERCPU_TEMP_SIZE_4K};

    #[test]
    fn temporary_slots_are_aligned_and_disjoint() {
        for (page_size, slots, base, size) in [
            (
                PageSize::Regular,
                PERCPU_TEMP_SLOTS_4K,
                SVSM_PERCPU_TEMP_BASE_4K,
                SVSM_PERCPU_TEMP_SIZE_4K,
            ),
            (
                PageSize::Huge,
                PERCPU_TEMP_SLOTS_2M,
                SVSM_PERCPU_TEMP_BASE_2M,
                SVSM_PERCPU_TEMP_SIZE_2M,
            ),
        ] {
            let len = usize::from(page_size);
            let mut next = base;
            for cpu in 0..MAX_CPUS {
                for slot in 0..slots {
                    let addr = slot_address(cpu, page_size, slot);
                    assert_eq!(addr, next);
                    assert!(addr.is_aligned(len));
                    next = addr + 2 * len;
                }
            }
            assert_eq!(next, base + size);
        }
    }

    #[test]
    #[cfg(test_in_svsm)]
    fn temporary_slots_exhaust_and_reuse() {
        extern crate alloc;

        use crate::cpu::percpu::PERCPU_AREAS;
        use crate::mm::pagetable::with_pgtable;
        use crate::mm::{PageBox, TryPtr, virt_to_phys};
        use crate::task::set_affinity;

        let mut page = PageBox::<[u8; PAGE_SIZE]>::try_new_zeroed().unwrap();
        let original = virt_to_phys(page.vaddr());
        let other_page = PageBox::<[u8; PAGE_SIZE]>::try_new_zeroed().unwrap();
        let other = virt_to_phys(other_page.vaddr());
        page[0] = 42;
        let mut regular: alloc::vec::Vec<_> = (0..PERCPU_TEMP_SLOTS_4K)
            .map(|_| PerCPUPageMappingGuard::create_4k(original).unwrap())
            .collect();
        // Exercise the huge-page PTE and allocator without accessing the page.
        let huge: alloc::vec::Vec<_> = (0..PERCPU_TEMP_SLOTS_2M)
            .map(|_| PerCPUPageMappingGuard::create_2m(PhysAddr::null()).unwrap())
            .collect();
        assert!(matches!(
            PerCPUPageMappingGuard::create_4k(original),
            Err(SvsmError::Mem)
        ));
        assert!(matches!(
            PerCPUPageMappingGuard::create_2m(PhysAddr::null()),
            Err(SvsmError::Mem)
        ));

        let addr = regular.last().unwrap().virt_addr();
        let ptr = TryPtr::<u8>::new(addr);
        // SAFETY: The guard currently maps the live backing page.
        assert_eq!(unsafe { ptr.read() }.unwrap(), 42);
        drop(regular.pop());
        assert!(with_pgtable(|pt| pt.phys_addr(addr)).is_err());
        let replacement = PerCPUPageMappingGuard::create_4k(other).unwrap();
        assert_eq!(replacement.virt_addr(), addr);
        // SAFETY: The replacement guard maps the live zeroed backing page.
        assert_eq!(unsafe { ptr.read() }.unwrap(), 0);
        drop(replacement);
        let first = slot_address(this_cpu_shared().cpu_index(), PageSize::Regular, 0);
        drop(regular);
        drop(huge);

        let cpu = this_cpu_shared().cpu_index();
        if PERCPU_AREAS.len() > 1 {
            set_affinity((cpu + 1) % PERCPU_AREAS.len());
            let mapping = PerCPUPageMappingGuard::create_4k(original).unwrap();
            assert_ne!(mapping.virt_addr(), first);
            drop(mapping);
            set_affinity(cpu);
        }
    }
}
