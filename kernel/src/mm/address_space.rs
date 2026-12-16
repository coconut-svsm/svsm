// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use crate::address::{PhysAddr, VirtAddr};
use crate::cpu::cpuset::MAX_CPUS;
use crate::mm::pagetable::{PageFrame, PageTable};
use crate::utils::immut_after_init::ImmutAfterInitCell;

use verus_stub::*;
#[cfg(verus_keep_ghost)]
include!("address_space.verus.rs");

#[verus_verify]
#[derive(Debug, Copy, Clone)]
#[cfg_attr(not(any(test, target_os = "none")), expect(dead_code))]
pub struct FixedAddressMappingRange {
    virt_start: VirtAddr,
    virt_end: VirtAddr,
    phys_start: PhysAddr,
}

#[verus_verify]
impl FixedAddressMappingRange {
    #[verus_spec(ret =>
        requires
            Self::req_new(virt_start, virt_end, phys_start),
        ensures
            ret@ == LinearMap::spec_new(virt_start, virt_end, phys_start)
    )]
    pub fn new(virt_start: VirtAddr, virt_end: VirtAddr, phys_start: PhysAddr) -> Self {
        Self {
            virt_start,
            virt_end,
            phys_start,
        }
    }

    #[cfg(target_os = "none")]
    #[verus_spec(ret =>
        ensures
            ret == self@.spec_phys_to_virt(paddr@ as int)
    )]
    fn phys_to_virt(&self, paddr: PhysAddr) -> Option<VirtAddr> {
        proof! {self.use_type_invariant();}
        if paddr < self.phys_start {
            None
        } else {
            let size: usize = self.virt_end - self.virt_start;
            if paddr - self.phys_start >= size {
                None
            } else {
                let offset: usize = paddr - self.phys_start;
                Some(self.virt_start + offset)
            }
        }
    }
}

#[derive(Debug, Copy, Clone)]
#[cfg_attr(not(target_os = "none"), expect(dead_code))]
pub struct FixedAddressMapping {
    kernel_mapping: FixedAddressMappingRange,
    heap_mapping: Option<FixedAddressMappingRange>,
}

static FIXED_MAPPING: ImmutAfterInitCell<FixedAddressMapping> = ImmutAfterInitCell::uninit();

pub fn init_kernel_mapping_info(
    kernel_mapping: FixedAddressMappingRange,
    heap_mapping: Option<FixedAddressMappingRange>,
) {
    let mapping = FixedAddressMapping {
        kernel_mapping,
        heap_mapping,
    };
    FIXED_MAPPING
        .init_from_ref(&mapping)
        .expect("Already initialized fixed mapping info");
}

#[cfg(target_os = "none")]
pub fn virt_to_phys(vaddr: VirtAddr) -> PhysAddr {
    match PageTable::virt_to_frame(vaddr) {
        Some(paddr) => paddr.address(),
        None => {
            panic!("Invalid virtual address {:#018x}", vaddr);
        }
    }
}

#[cfg(target_os = "none")]
pub fn virt_to_page_frame(vaddr: VirtAddr) -> PhysAddr {
    match PageTable::virt_to_frame(vaddr) {
        Some(paddr) => paddr.page_frame(),
        None => {
            panic!("Invalid virtual address {:#018x}", vaddr);
        }
    }
}

pub fn virt_to_frame(vaddr: VirtAddr) -> PageFrame {
    match PageTable::virt_to_frame(vaddr) {
        Some(paddr) => paddr,
        None => {
            panic!("Invalid virtual address {:#018x}", vaddr);
        }
    }
}

#[cfg(target_os = "none")]
pub fn phys_to_virt(paddr: PhysAddr) -> VirtAddr {
    if let Some(addr) = FIXED_MAPPING.kernel_mapping.phys_to_virt(paddr) {
        return addr;
    }
    if let Some(ref mapping) = FIXED_MAPPING.heap_mapping {
        if let Some(addr) = mapping.phys_to_virt(paddr) {
            return addr;
        }
    }

    panic!("Invalid physical address {:#018x}", paddr);
}

#[cfg(not(target_os = "none"))]
pub fn virt_to_page_frame(vaddr: VirtAddr) -> PhysAddr {
    use crate::address::Address;
    PhysAddr::from(vaddr.bits())
}

#[cfg(not(target_os = "none"))]
pub fn virt_to_phys(vaddr: VirtAddr) -> PhysAddr {
    virt_to_page_frame(vaddr)
}

#[cfg(not(target_os = "none"))]
pub fn phys_to_virt(paddr: PhysAddr) -> VirtAddr {
    use crate::address::Address;
    VirtAddr::from(paddr.bits())
}

// Address space definitions for SVSM virtual memory layout

/// Size helpers
pub const SIZE_1K: usize = 1024;
pub const SIZE_1M: usize = SIZE_1K * 1024;
pub const SIZE_1G: usize = SIZE_1M * 1024;

/// Pagesize definitions
pub const PAGE_SIZE: usize = SIZE_1K * 4;
pub const PAGE_SIZE_2M: usize = SIZE_1M * 2;

/// More size helpers
pub const SIZE_LEVEL3: usize = 1usize << ((9 * 3) + 12);
pub const SIZE_LEVEL2: usize = 1usize << ((9 * 2) + 12);
#[expect(clippy::identity_op)]
pub const SIZE_LEVEL1: usize = 1usize << ((9 * 1) + 12);
#[expect(clippy::erasing_op, clippy::identity_op)]
pub const SIZE_LEVEL0: usize = 1usize << ((9 * 0) + 12);

// Stack definitions
pub const STACK_PAGES: usize = 8;
pub const STACK_SIZE: usize = PAGE_SIZE * STACK_PAGES;
pub const STACK_GUARD_SIZE: usize = STACK_SIZE;
pub const STACK_TOTAL_SIZE: usize = STACK_SIZE + STACK_GUARD_SIZE;

pub const fn virt_from_idx(idx: usize) -> VirtAddr {
    VirtAddr::new(idx << ((3 * 9) + 12))
}

/// Level3 page-table index shared between all CPUs
pub const PGTABLE_LVL3_IDX_SHARED: usize = 511;

/// Base Address of shared memory region
pub const SVSM_GLOBAL_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_SHARED);

/// Shared mappings region start
pub const SVSM_GLOBAL_MAPPING_BASE: VirtAddr = SVSM_GLOBAL_BASE.const_add(256 * SIZE_1G);

/// Shared mappings region end
pub const SVSM_GLOBAL_MAPPING_END: VirtAddr = SVSM_GLOBAL_MAPPING_BASE.const_add(SIZE_1G);

/// Top-level index of the shared kernel VMR.
pub const PGTABLE_LVL3_IDX_GLOBAL_VMR: usize = 509;
pub const SVSM_GLOBAL_VMR_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_GLOBAL_VMR);
pub const SVSM_GLOBAL_VMR_END: VirtAddr = SVSM_GLOBAL_VMR_BASE.const_add(SIZE_LEVEL3);

/// PerCPU mappings level 3 index
pub const PGTABLE_LVL3_IDX_PERCPU: usize = 510;

/// Base address of the per-CPU memory region.
pub const SVSM_PERCPU_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_PERCPU);

/// End address of the per-CPU memory region.
pub const SVSM_PERCPU_END: VirtAddr = SVSM_PERCPU_BASE.const_add(SIZE_LEVEL3);

pub(crate) const PERCPU_SECTION_STRIDE: usize = 64 * SIZE_1K;
// Keep this limit in sync with svsm.lds.
#[cfg(target_os = "none")]
pub(crate) const PERCPU_TEMPLATE_LIMIT: usize = 32 * SIZE_1K;

// The VMSA and CAA sit at the top of each slot, with an unmapped page
// above, between, and below the mappings.
pub(crate) const PERCPU_VMSA_OFFSET: usize = PERCPU_SECTION_STRIDE - 2 * PAGE_SIZE;
pub(crate) const PERCPU_CAA_OFFSET: usize = PERCPU_SECTION_STRIDE - 4 * PAGE_SIZE;

const _: () = assert!(PERCPU_SECTION_STRIDE % PAGE_SIZE == 0);

#[cfg(target_os = "none")]
const _: () = {
    assert!(PERCPU_TEMPLATE_LIMIT % PAGE_SIZE == 0);
    assert!(PERCPU_TEMPLATE_LIMIT + PAGE_SIZE <= PERCPU_CAA_OFFSET);
};

/// Number of live temporary mappings per CPU, by page size.
pub const PERCPU_TEMP_SLOTS_2M: usize = 1;
pub const PERCPU_TEMP_SLOTS_4K: usize = 2;

// Each temporary mapping slot is followed by an equally sized unmapped guard.
pub const SVSM_PERCPU_TEMP_SIZE_2M: usize = MAX_CPUS * PERCPU_TEMP_SLOTS_2M * 2 * PAGE_SIZE_2M;
pub const SVSM_PERCPU_TEMP_SIZE_4K: usize = MAX_CPUS * PERCPU_TEMP_SLOTS_4K * 2 * PAGE_SIZE;

// Place regions consecutively, allowing explicit gaps at fixed offsets.
macro_rules! address_space_layout {
    (base: $base:expr, limit: $limit:expr; $($regions:tt)*) => {
        address_space_layout!(@place $base, $limit, $base; $($regions)*);
    };
    (@place $base:expr, $limit:expr, $next:expr;) => {
        const _: () = assert!(($next).as_usize() <= ($limit).as_usize());
    };
    (@place $base:expr, $limit:expr, $next:expr; at $offset:expr; $($rest:tt)*) => {
        const _: () = assert!(
            ($next).as_usize() <= ($base).const_add($offset).as_usize()
        );
        address_space_layout!(@place $base, $limit, ($base).const_add($offset); $($rest)*);
    };
    (@place $base:expr, $limit:expr, $next:expr;
     $(#[$doc:meta])* $vis:vis $name:ident: $size:expr, align $align:expr; $($rest:tt)*) => {
        $(#[$doc])*
        $vis const $name: VirtAddr = $next;
        address_space_layout!(@place $base, $limit, {
            let size = $size;
            let align = $align;
            assert!(size > 0 && size % align == 0);
            assert!($name.as_usize() % align == 0);
            $name.const_add(size)
        }; $($rest)*);
    };
}

address_space_layout! {
    base: SVSM_PERCPU_BASE, limit: SVSM_PERCPU_END;

    at SIZE_LEVEL1;
    /// Shadow stack address of the per-CPU init task.
    pub SVSM_SHADOW_STACKS_INIT_TASK: STACK_TOTAL_SIZE, align PAGE_SIZE;
    /// Stack address to use during context switches.
    pub SVSM_CONTEXT_SWITCH_STACK: STACK_TOTAL_SIZE, align PAGE_SIZE;
    /// Shadow stack address to use during context switches.
    pub SVSM_CONTEXT_SWITCH_SHADOW_STACK: STACK_TOTAL_SIZE, align PAGE_SIZE;
    /// Double-fault IST stack base address.
    pub SVSM_STACK_IST_DF_BASE: STACK_TOTAL_SIZE, align PAGE_SIZE;
    /// Double-fault ISST shadow stack base address.
    pub SVSM_SHADOW_STACK_ISST_DF_BASE: STACK_TOTAL_SIZE, align PAGE_SIZE;
    /// Per-CPU XSAVE context area base address.
    pub SVSM_XSAVE_AREA_BASE: STACK_TOTAL_SIZE, align PAGE_SIZE;

    /// CPU-indexed slots for the linker template copies and guest mappings.
    pub(crate) PERCPU_SECTION_BASE: MAX_CPUS * PERCPU_SECTION_STRIDE, align PERCPU_SECTION_STRIDE;

    at SIZE_LEVEL2;
    /// Temporary 2 MiB mapping slots.
    pub SVSM_PERCPU_TEMP_BASE_2M: SVSM_PERCPU_TEMP_SIZE_2M, align PAGE_SIZE_2M;
    /// Temporary 4 KiB mapping slots.
    pub SVSM_PERCPU_TEMP_BASE_4K: SVSM_PERCPU_TEMP_SIZE_4K, align PAGE_SIZE;
}

/// Base address of the per-CPU stack region.
pub const SVSM_PERCPU_STACKS_BASE: VirtAddr = SVSM_SHADOW_STACKS_INIT_TASK;
/// Base address of the IST stacks.
pub const SVSM_STACKS_IST_BASE: VirtAddr = SVSM_STACK_IST_DF_BASE;

/// Task mappings level 3 index
pub const PGTABLE_LVL3_IDX_PERTASK: usize = 508;

/// Base address of task memory region
pub const SVSM_PERTASK_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_PERTASK);

/// End address of task memory region
pub const SVSM_PERTASK_END: VirtAddr = SVSM_PERTASK_BASE.const_add(SIZE_LEVEL3);

/// Page table self-map level 3 index
pub const PGTABLE_LVL3_IDX_PTE_SELFMAP: usize = 493;
const _: () = assert!(PGTABLE_LVL3_IDX_PTE_SELFMAP == bootimg::PGTABLE_LVL3_IDX_PTE_SELFMAP);

pub const SVSM_PTE_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_PTE_SELFMAP);

//
// User-space mapping constants
//

/// Start of user memory address range
pub const USER_MEM_START: VirtAddr = VirtAddr::new(0);

/// End of user memory address range
pub const USER_MEM_END: VirtAddr = USER_MEM_START.const_add(256 * SIZE_LEVEL3);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::locking::SpinLock;

    static KERNEL_MAPPING_TEST: ImmutAfterInitCell<FixedAddressMapping> =
        ImmutAfterInitCell::uninit();
    static INITIALIZED: SpinLock<bool> = SpinLock::new(false);

    fn init_km_testing() {
        let mut initialized = INITIALIZED.lock();
        if *initialized {
            return;
        }
        let kernel_mapping = FixedAddressMappingRange::new(
            VirtAddr::new(0x1000),
            VirtAddr::new(0x2000),
            PhysAddr::new(0x3000),
        );
        let mapping = FixedAddressMapping {
            kernel_mapping,
            heap_mapping: None,
        };
        KERNEL_MAPPING_TEST.init_from_ref(&mapping).unwrap();
        *initialized = true;
    }

    #[test]
    #[cfg_attr(test_in_svsm, ignore = "Offline testing")]
    fn test_init_kernel_mapping_info() {
        init_km_testing();

        let km = &KERNEL_MAPPING_TEST;

        assert_eq!(km.kernel_mapping.virt_start, VirtAddr::new(0x1000));
        assert_eq!(km.kernel_mapping.virt_end, VirtAddr::new(0x2000));
        assert_eq!(km.kernel_mapping.phys_start, PhysAddr::new(0x3000));
    }

    #[test]
    #[cfg(target_os = "none")]
    fn test_virt_to_phys() {
        let virt_start = FIXED_MAPPING.kernel_mapping.virt_start;
        let phys_start = FIXED_MAPPING.kernel_mapping.phys_start;

        let paddr = virt_to_phys(virt_start);

        assert_eq!(paddr, phys_start);
    }

    #[test]
    #[cfg(not(target_os = "none"))]
    fn test_virt_to_phys() {
        let vaddr = VirtAddr::new(0x1500);
        let paddr = virt_to_phys(vaddr);

        assert_eq!(paddr, PhysAddr::new(0x1500));
    }

    #[test]
    #[cfg(target_os = "none")]
    fn test_phys_to_virt() {
        let virt_start = FIXED_MAPPING.kernel_mapping.virt_start;
        let phys_start = FIXED_MAPPING.kernel_mapping.phys_start;

        let vaddr = phys_to_virt(phys_start);

        assert_eq!(vaddr, virt_start);
    }

    #[test]
    #[cfg(not(target_os = "none"))]
    fn test_phys_to_virt() {
        let paddr = PhysAddr::new(0x4500);
        let vaddr = phys_to_virt(paddr);

        assert_eq!(vaddr, VirtAddr::new(0x4500));
    }
}
