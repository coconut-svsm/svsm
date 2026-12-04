// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025 SUSE LLC
// Copyright (c) 2025 AMD Inc.
//
// Author: Joerg Roedel <joerg.roedel@amd.com>

extern crate alloc;
use core::borrow::Borrow;

use alloc::sync::Arc;

use crate::error::SvsmError;
use crate::mm::pagetable::PTEntryFlags;
use crate::mm::vm::{PcidSet, PrivateVmAllocator, TaskVmAllocator, VMR, VmRange};
use crate::mm::{AddrSpaceDescriptor, SVSM_PERTASK, USER_MEM};

/// The per-task kernel-mode virtual memory range.
#[derive(Debug)]
pub struct TaskVm;

impl VmRange for TaskVm {
    const DESCRIPTOR: AddrSpaceDescriptor = SVSM_PERTASK;
    const PT_FLAGS: PTEntryFlags = PTEntryFlags::empty();
    type Allocator = TaskVmAllocator;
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
    /// Task virtual memory range for use at CPL 0
    vm_kernel_range: VMR<TaskVm>,

    /// Task virtual memory range for use at CPL 3 - None for kernel tasks
    vm_user_range: Option<VMR<UserVm>>,

    /// PCIDs of every page-table root that has populated this mm's VMRs.
    /// Owned here; both VMRs hold only an `Arc` clone for unmap shootdowns.
    pcid_set: Arc<PcidSet>,
}

impl TaskMM {
    /// Creates and initializes a new `TaskMM` structure.
    ///
    /// # Arguments
    ///
    /// * `user_vmr` - Optional `[VMR]` for the user-mode portion of the tasks address space.
    ///
    /// # Returns
    ///
    /// `Ok(TaskMM)` on success, `Err(SvsmError)` on failure.
    pub fn create(mut user_vmr: Option<VMR<UserVm>>) -> Result<Self, SvsmError> {
        let mut vm_kernel_range = VMR::new();
        vm_kernel_range.initialize()?;

        // Own the shootdown set on the mm; hand each VMR a ref for unmaps.
        let pcid_set = PcidSet::new();
        vm_kernel_range.set_pcid_set(pcid_set.clone());
        if let Some(ref mut user) = user_vmr {
            user.set_pcid_set(pcid_set.clone());
        }

        Ok(TaskMM {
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
    pub fn kernel_range(&self) -> &VMR<TaskVm> {
        &self.vm_kernel_range
    }

    /// Return an optional reference to the `[VMR]` for the per-task user region.
    ///
    /// # Returns
    ///
    /// `Some(&VMR)` referencing the user-mode `[VMR]` for a user-task, `None` otherwise.
    pub fn user_range(&self) -> Option<&VMR<UserVm>> {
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

impl Borrow<VMR<TaskVm>> for Arc<TaskMM> {
    fn borrow(&self) -> &VMR<TaskVm> {
        self.kernel_range()
    }
}
