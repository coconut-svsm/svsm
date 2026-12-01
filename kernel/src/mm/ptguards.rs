// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use super::pagetable::PTEntryFlags;
use crate::address::{Address, PhysAddr, VirtAddr};
use crate::cpu::tlb::flush_tlb_global_percpu_range;
use crate::error::SvsmError;
use crate::mm::pagetable::with_pgtable_mut;
use crate::mm::virtualrange::VRangeAlloc;
use crate::types::{PAGE_SIZE, PageSize};
use crate::utils::MemoryRegion;
use core::marker::PhantomData;
use core::mem;
use core::ops::{Deref, DerefMut};
use zerocopy::FromBytes;

/// Guard for a per-CPU page mapping to ensure adequate cleanup if drop.
#[derive(Debug)]
#[must_use = "if unused the mapping will immediately be unmapped"]
pub struct PerCPUPageMappingGuard {
    mapping: VRangeAlloc,
    phys_base: PhysAddr,
}

impl PerCPUPageMappingGuard {
    /// Temporarily maps one private physical page of the requested size.
    pub(crate) fn create(paddr: PhysAddr, page_size: PageSize) -> Result<Self, SvsmError> {
        let len = usize::from(page_size);
        if !paddr.is_aligned(len) || paddr.checked_add(len).is_none() {
            return Err(SvsmError::InvalidAddress);
        }

        let flags = PTEntryFlags::data();
        let mapping = match page_size {
            PageSize::Regular => {
                let range = VRangeAlloc::new_4k(len, 0)?;
                with_pgtable_mut(|pg| pg.map_4k(range.region().start(), paddr, flags, false))?;
                range
            }
            PageSize::Huge => {
                let range = VRangeAlloc::new_2m(len, 0)?;
                with_pgtable_mut(|pg| pg.map_2m(range.region().start(), paddr, flags, false))?;
                range
            }
        };

        Ok(Self {
            mapping,
            phys_base: paddr,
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
        self.mapping.region().start()
    }

    /// Returns the physical base address of the mapped region.
    pub const fn phys_base(&self) -> PhysAddr {
        self.phys_base
    }

    /// Returns the physical address region mapped by this guard
    pub fn phys_region(&self) -> MemoryRegion<PhysAddr> {
        MemoryRegion::new(self.phys_base, self.mapping.region().len())
    }
}

impl Drop for PerCPUPageMappingGuard {
    fn drop(&mut self) {
        let region = self.mapping.region();
        let size = if self.mapping.huge() {
            with_pgtable_mut(|pg| pg.unmap_region_2m(region));
            PageSize::Huge
        } else {
            with_pgtable_mut(|pg| pg.unmap_region_4k(region));
            PageSize::Regular
        };

        flush_tlb_global_percpu_range(region, size);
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
    /// The caller must guarantee that the physical address is valid.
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
