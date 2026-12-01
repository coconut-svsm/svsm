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

/// Base Address of shared memory region
pub const SVSM_PERCPU_BASE: VirtAddr = virt_from_idx(PGTABLE_LVL3_IDX_PERCPU);

/// End Address of per-cpu memory region
pub const SVSM_PERCPU_END: VirtAddr = SVSM_PERCPU_BASE.const_add(SIZE_LEVEL3);

/// PerCPU CAA mappings
pub const SVSM_PERCPU_CAA_BASE: VirtAddr = SVSM_PERCPU_BASE.const_add(2 * SIZE_LEVEL0);

/// PerCPU VMSA mappings
pub const SVSM_PERCPU_VMSA_BASE: VirtAddr = SVSM_PERCPU_BASE.const_add(4 * SIZE_LEVEL0);

/// Region for PerCPU Stacks
pub const SVSM_PERCPU_STACKS_BASE: VirtAddr = SVSM_PERCPU_BASE.const_add(SIZE_LEVEL1);

/// Shadow stack address of the per-cpu init task
pub const SVSM_SHADOW_STACKS_INIT_TASK: VirtAddr = SVSM_PERCPU_STACKS_BASE;

/// Stack address to use during context switches
pub const SVSM_CONTEXT_SWITCH_STACK: VirtAddr =
    SVSM_SHADOW_STACKS_INIT_TASK.const_add(STACK_TOTAL_SIZE);

/// Shadow stack address to use during context switches
pub const SVSM_CONTEXT_SWITCH_SHADOW_STACK: VirtAddr =
    SVSM_CONTEXT_SWITCH_STACK.const_add(STACK_TOTAL_SIZE);

///  IST Stacks base address
pub const SVSM_STACKS_IST_BASE: VirtAddr =
    SVSM_CONTEXT_SWITCH_SHADOW_STACK.const_add(STACK_TOTAL_SIZE);

/// DoubleFault IST stack base address
pub const SVSM_STACK_IST_DF_BASE: VirtAddr = SVSM_STACKS_IST_BASE;
/// DoubleFault ISST shadow stack base address
pub const SVSM_SHADOW_STACK_ISST_DF_BASE: VirtAddr =
    SVSM_STACKS_IST_BASE.const_add(STACK_TOTAL_SIZE);

/// PerCPU XSave Context area base address
pub const SVSM_XSAVE_AREA_BASE: VirtAddr =
    SVSM_SHADOW_STACK_ISST_DF_BASE.const_add(STACK_TOTAL_SIZE);

/// Number of live temporary mappings per CPU, by page size.
pub const PERCPU_TEMP_SLOTS_2M: usize = 1;
pub const PERCPU_TEMP_SLOTS_4K: usize = 2;

// Each slot is followed by an unmapped guard of the same size.
pub const SVSM_PERCPU_TEMP_BASE_2M: VirtAddr = SVSM_PERCPU_BASE.const_add(SIZE_LEVEL2);
pub const SVSM_PERCPU_TEMP_SIZE_2M: usize = MAX_CPUS * PERCPU_TEMP_SLOTS_2M * 2 * PAGE_SIZE_2M;
pub const SVSM_PERCPU_TEMP_BASE_4K: VirtAddr =
    SVSM_PERCPU_TEMP_BASE_2M.const_add(SVSM_PERCPU_TEMP_SIZE_2M);
pub const SVSM_PERCPU_TEMP_SIZE_4K: usize = MAX_CPUS * PERCPU_TEMP_SLOTS_4K * 2 * PAGE_SIZE;

const _: () = {
    assert!(PERCPU_TEMP_SLOTS_2M > 0);
    assert!(PERCPU_TEMP_SLOTS_4K > 0);
    assert!(SVSM_PERCPU_TEMP_BASE_2M.as_usize() % PAGE_SIZE_2M == 0);
    assert!(SVSM_PERCPU_TEMP_BASE_4K.as_usize() % PAGE_SIZE == 0);
    assert!(
        SVSM_PERCPU_TEMP_BASE_4K
            .const_add(SVSM_PERCPU_TEMP_SIZE_4K)
            .as_usize()
            <= SVSM_PERCPU_END.as_usize()
    );
};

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
