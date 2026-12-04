// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2026 Advanced Micro Devices, Inc.
//
// Author: Joerg Roedel <joerg.roedel@amd.com>

#[macro_use]
mod key;
mod legacy;

#[doc(hidden)]
pub use key::PerCpuStorage;
#[cfg(target_os = "none")]
pub(super) use key::allocate_percpu_section;
pub(super) use key::initialize_percpu_area;
pub(crate) use key::mark_percpu_ready;
pub(super) use key::percpu_gs_base;
pub use key::{PerCpuKey, try_current_cpu_index};
pub use legacy::{
    GuestVmsaRef, PERCPU_AREAS, PERCPU_SHARED_INDEX_OFFSET, PERCPU_VMSAS, PerCpuAreas,
    PerCpuShared, PerCpuVmsas, VmsaRegistryEntry, cpu_idle_loop, current_task,
};
pub(crate) use legacy::{alloc_guest_vmsa, guest_vmsa_ref, update_guest_mappings};
