// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025 SUSE LLC
// Copyright (c) 2025 AMD Inc.
//
// Author: Joerg Roedel <joerg.roedel@amd.com>

extern crate alloc;
use core::borrow::Borrow;

use alloc::sync::Arc;

use crate::address::VirtAddr;
use crate::error::SvsmError;
use crate::locking::SpinLock;
use crate::mm::pagetable::PTEntryFlags;
use crate::mm::vm::{PcidSet, PrivateVmAllocator, VMR, VMReserved, VmRange, Vmr};
use crate::mm::{AddrSpaceDescriptor, USER_MEM};
use crate::mm::{SVSM_PERTASK, alloc::AllocError};
use crate::utils::MemoryRegion;
use crate::utils::bitmap_allocator::{BitmapAllocator, BitmapAllocator1024};

static KTASK_VADDR_BITMAP: SpinLock<BitmapAllocator1024> =
    SpinLock::new(BitmapAllocator1024::new_empty());

// The task virtual range guard manages the allocation of a task virtual
// address range within the task address space.  The address range is reserved
// as long as the guard continues to exist.
#[derive(Debug)]
struct TaskVirtualRegionGuard {
    index: usize,
}

impl TaskVirtualRegionGuard {
    fn alloc() -> Result<Self, SvsmError> {
        let index = KTASK_VADDR_BITMAP
            .lock()
            .alloc(1, 0)
            .ok_or(SvsmError::Alloc(AllocError::OutOfMemory))?;
        Ok(Self { index })
    }

    fn vaddr_region(&self) -> MemoryRegion<VirtAddr> {
        const SPAN: usize = SVSM_PERTASK.size() / BitmapAllocator1024::CAPACITY;
        let base = SVSM_PERTASK.base() + (self.index * SPAN);
        MemoryRegion::<VirtAddr>::new(base, SPAN)
    }
}

impl Drop for TaskVirtualRegionGuard {
    fn drop(&mut self) {
        KTASK_VADDR_BITMAP.lock().free(self.index, 1);
    }
}

/// The per-task user-mode virtual memory range.
#[derive(Debug)]
pub struct UserVm;

impl VmRange for UserVm {
    const DESCRIPTOR: AddrSpaceDescriptor = USER_MEM;
    const PT_FLAGS: PTEntryFlags = PTEntryFlags::USER;
    type Allocator = PrivateVmAllocator<Self>;
}

#[derive(Debug)]
pub struct TaskMM {
    /// Virtual address region that has been allocated for this task.
    /// This is not referenced but must be stored so that it is dropped when
    /// the Task is dropped.
    _ktask_region: TaskVirtualRegionGuard,

    /// Task virtual memory range for use at CPL 0
    vm_kernel_range: VMR,

    /// Task virtual memory range for use at CPL 3 - None for kernel tasks
    vm_user_range: Option<Vmr<UserVm>>,

    /// PCIDs of every page-table root that has populated this mm's VMRs.
    /// Owned here; both VMRs hold only an `Arc` clone for unmap shootdowns.
    pcid_set: Arc<PcidSet>,
}

impl TaskMM {
    /// Creates and initializes a new `TaskMM` structure.
    ///
    /// # Arguments
    ///
    /// * `user_vmr` - Optional `[Vmr]` for the user-mode portion of the tasks address space.
    ///
    /// # Returns
    ///
    /// `Ok(TaskMM)` on success, `Err(SvsmError)` on failure.
    pub fn create(mut user_vmr: Option<Vmr<UserVm>>) -> Result<Self, SvsmError> {
        let ktask_region = TaskVirtualRegionGuard::alloc()?;
        let kvregion = ktask_region.vaddr_region();

        // A VMR must have a size of exactly one VMR_GRANULE, so use the whole
        // per-TASK virtual address space
        let mut vm_kernel_range = VMR::new(SVSM_PERTASK, PTEntryFlags::empty())?;

        // Now limit the usable virtual address space by inserting `VMReserved`
        // mappings. These mappings are empty, but prevent the VMR from
        // inserting new mappings in the address space covered by them.
        if kvregion.start() > SVSM_PERTASK.base() {
            let size = kvregion.start() - SVSM_PERTASK.base();
            let mapping = VMReserved::new_mapping(size);
            vm_kernel_range.insert_at(SVSM_PERTASK.base(), mapping)?;
        }

        if kvregion.end() < SVSM_PERTASK.end() {
            let size = SVSM_PERTASK.end() - kvregion.end();
            let mapping = VMReserved::new_mapping(size);
            vm_kernel_range.insert_at(kvregion.end(), mapping)?;
        }

        // SAFETY: The selected kernel mode task address range is the only
        // range that will live within the top-level entry associated with the
        // task address space.
        unsafe {
            vm_kernel_range.initialize()?;
        }

        // Own the shootdown set on the mm; hand each VMR a ref for unmaps.
        let pcid_set = PcidSet::new();
        vm_kernel_range.set_pcid_set(pcid_set.clone());
        if let Some(ref mut user) = user_vmr {
            user.set_pcid_set(pcid_set.clone());
        }

        Ok(TaskMM {
            _ktask_region: ktask_region,
            vm_kernel_range,
            vm_user_range: user_vmr,
            pcid_set,
        })
    }

    /// Return a reference to the `[VMR]` for the per-task kernel region.
    ///
    /// # Returns
    ///
    /// Reference to the kernel region `[VMR]`.
    pub fn kernel_range(&self) -> &VMR {
        &self.vm_kernel_range
    }

    /// Return an otional reference to the `[Vmr]` for the per-task user region.
    ///
    /// # Returns
    ///
    /// `Some(&VMR)` referencing the user-mode `[Vmr]` for a user-task, `None` otherwise.
    pub fn user_range(&self) -> Option<&Vmr<UserVm>> {
        self.vm_user_range.as_ref()
    }

    /// Register `pcid` for shootdowns on this mm's VMRs.
    pub fn append_pcid(&self, pcid: u16) {
        self.pcid_set.insert(pcid);
    }

    /// Unregister `pcid` from this mm's VMR shootdown set.
    pub fn remove_pcid(&self, pcid: u16) {
        self.pcid_set.remove(pcid);
    }
}

impl Borrow<VMR> for Arc<TaskMM> {
    fn borrow(&self) -> &VMR {
        self.kernel_range()
    }
}
