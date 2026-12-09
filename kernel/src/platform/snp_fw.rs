// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;

use crate::address::PhysAddr;
use crate::boot_params::BootParams;
use crate::cpu::cpuid::copy_cpuid_table_to;
use crate::cpu::percpu::{PERCPU_VMSAS, this_cpu};
use crate::cpu::smp::this_cpu_shared;
use crate::error::SvsmError;
use crate::mm::PerCPUPageMappingGuard;
use crate::platform::snp::SnpPlatform;
use crate::platform::{PageStateChangeOp, PageValidateOp, SvsmPlatform};
use crate::sev::ghcb::with_current_ghcb;
use crate::sev::secrets_page;
use crate::sev::utils::rmp_grant_guest_access_page;
use crate::types::{GUEST_VMPL, PAGE_SIZE};
use crate::utils::{MemoryRegion, zero_mem_region};
use alloc::vec::Vec;

#[derive(Clone, Debug, Default)]
pub struct SevFWMetaData {
    pub cpuid_page: Option<PhysAddr>,
    pub secrets_page: Option<PhysAddr>,
    pub caa_page: Option<PhysAddr>,
    pub valid_mem: Vec<MemoryRegion<PhysAddr>>,
}

impl SevFWMetaData {
    pub const fn new() -> Self {
        Self {
            cpuid_page: None,
            secrets_page: None,
            caa_page: None,
            valid_mem: Vec::new(),
        }
    }

    pub fn add_valid_mem(&mut self, base: PhysAddr, len: usize) {
        self.valid_mem.push(MemoryRegion::new(base, len));
    }
}

/// Firmware memory that the guest is granted access to.
#[derive(Clone, Copy, Debug)]
enum FwMemRegion {
    /// Memory that has not been validated yet.
    Unvalidated(MemoryRegion<PhysAddr>),
    /// Already validated, by the IGVM loader or by the SVSM.
    Validated(MemoryRegion<PhysAddr>),
}

/// Grants the guest VMPL access to `fw_region`, after validating and zeroing
/// it if it is not validated yet.
///
/// # Safety
///
/// The caller must have verified that the given physical memory region is
/// private to the CVM and that it does not alias SVSM memory.
unsafe fn validate_fw_mem_region(
    platform: &SnpPlatform,
    boot_params: &BootParams<'_>,
    fw_region: FwMemRegion,
) -> Result<(), SvsmError> {
    let (region, validate) = match fw_region {
        FwMemRegion::Unvalidated(region) => {
            log::info!("Validating {region:#018x}");
            if boot_params.page_state_change_required() {
                platform.page_state_change(region, PageStateChangeOp::Private)?;
            }
            (region, true)
        }
        FwMemRegion::Validated(region) => {
            log::info!("Granting access to {region:#018x}");
            (region, false)
        }
    };

    for (paddr, size) in region.iter_pages_largest() {
        let len = usize::from(size);
        let guard = PerCPUPageMappingGuard::create(paddr, paddr + len, 0)?;
        let vaddr = guard.virt_addr();

        // SAFETY: the virtual address mapping is known to point to the guest
        // physical address range supplied by the caller.
        unsafe {
            if validate {
                let vregion = MemoryRegion::new(vaddr, len);
                platform.validate_virtual_page_range(vregion, PageValidateOp::Validate)?;
                zero_mem_region(vregion.start(), vregion.end());
            }
            rmp_grant_guest_access_page(vaddr, size)
                .inspect_err(|_| log::info!("rmpadjust failed for addr {vaddr:#018x}"))?;
        }
    }

    Ok(())
}

/// Sorts `regions`, merging the ones that overlap or are adjacent.
fn merge_regions(
    regions: impl IntoIterator<Item = MemoryRegion<PhysAddr>>,
) -> Vec<MemoryRegion<PhysAddr>> {
    let mut regions: Vec<_> = regions.into_iter().collect();
    regions.sort_unstable_by_key(|region| region.start());
    regions.dedup_by(|next, prev| {
        let contiguous = prev.contiguous(next);
        if contiguous {
            *prev = prev.merge(next);
        }
        contiguous
    });
    regions
}

/// Returns the firmware memory regions that the SVSM validates before
/// launching the firmware, sorted and merged.
fn svsm_validated_fw_regions(
    boot_params: &BootParams<'_>,
    fw_meta: &SevFWMetaData,
) -> Vec<MemoryRegion<PhysAddr>> {
    let pages = [fw_meta.cpuid_page, fw_meta.secrets_page, fw_meta.caa_page];
    let pages = pages
        .into_iter()
        .flatten()
        .map(|paddr| MemoryRegion::new(paddr, PAGE_SIZE));
    let regions = fw_meta
        .valid_mem
        .iter()
        .copied()
        .chain(pages)
        .chain(boot_params.unvalidated_memory_map());
    merge_regions(regions)
}

/// Validates and zeroes the firmware memory that is not validated yet, and
/// grants the guest access to all firmware memory.
pub fn validate_fw_memory(
    platform: &SnpPlatform,
    boot_params: &BootParams<'_>,
    fw_meta: &SevFWMetaData,
    kernel_region: &MemoryRegion<PhysAddr>,
) -> Result<(), SvsmError> {
    let regions = svsm_validated_fw_regions(boot_params, fw_meta);

    let fw_regions = boot_params.get_fw_regions();
    if regions
        .iter()
        .chain(&fw_regions)
        .any(|region| region.overlap(kernel_region))
    {
        log::error!("Firmware memory overlaps with the kernel");
        return Err(SvsmError::Firmware);
    }

    let unvalidated = regions.into_iter().map(FwMemRegion::Unvalidated);
    let validated = fw_regions.into_iter().map(FwMemRegion::Validated);
    // `validated` may contain some of the memory in `unvalidated`, so validate
    // that memory before granting access to it.
    for region in unvalidated.chain(validated) {
        // SAFETY: we've just checked that the firmware regions do not
        // overlap with the SVSM kernel
        unsafe { validate_fw_mem_region(platform, boot_params, region)? };
    }
    Ok(())
}

pub fn print_fw_meta(fw_meta: &SevFWMetaData) {
    log::info!("FW Meta Data");

    match fw_meta.cpuid_page {
        Some(addr) => log::info!("  CPUID Page   : {addr:#010x}"),
        None => log::info!("  CPUID Page   : None"),
    };

    match fw_meta.secrets_page {
        Some(addr) => log::info!("  Secrets Page : {addr:#010x}"),
        None => log::info!("  Secrets Page : None"),
    };

    match fw_meta.caa_page {
        Some(addr) => log::info!("  CAA Page     : {addr:#010x}"),
        None => log::info!("  CAA Page     : None"),
    };

    for region in &fw_meta.valid_mem {
        log::info!("  Pre-Validated Region {region:#018x}");
    }
}

/// # Safety
///
/// The caller must ensure that the given physical address is valid and writing
/// to it does not violate Rust's memory model.
unsafe fn copy_cpuid_table_to_fw(fw_addr: PhysAddr) -> Result<(), SvsmError> {
    let guard = PerCPUPageMappingGuard::create_4k(fw_addr)?;

    // SAFETY: the caller must uphold the safety requirements.
    unsafe {
        copy_cpuid_table_to(guard.virt_addr());
    }

    Ok(())
}

/// # Safety
///
/// The caller must ensure that the given physical address is valid and writing
/// to it does not violate Rust's memory model.
unsafe fn copy_secrets_page_to_fw(
    fw_addr: PhysAddr,
    caa_addr: PhysAddr,
    kernel_region: &MemoryRegion<PhysAddr>,
) -> Result<(), SvsmError> {
    let guard = PerCPUPageMappingGuard::create_4k(fw_addr)?;
    let start = guard.virt_addr();

    // Zero target
    // SAFETY: we trust PerCPUPageMappingGuard::create_4k() to return a
    // valid pointer to a correctly mapped region of size PAGE_SIZE.
    unsafe {
        zero_mem_region(start, start + PAGE_SIZE);
    }

    // Copy secrets page
    let mut fw_secrets_page = secrets_page().unwrap().copy_for_vmpl(GUEST_VMPL);

    fw_secrets_page.set_svsm_data(
        kernel_region.start().into(),
        kernel_region.len().try_into().unwrap(),
        u64::from(caa_addr),
    );

    // SAFETY: start points to a new allocated and zeroed page.
    unsafe {
        fw_secrets_page.copy_to(start);
    }

    Ok(())
}

/// # Safety
///
/// The caller must ensure that the given physical address is valid and writing
/// to it does not violate Rust's memory model.
unsafe fn zero_caa_page(fw_addr: PhysAddr) -> Result<(), SvsmError> {
    let guard = PerCPUPageMappingGuard::create_4k(fw_addr)?;
    let vaddr = guard.virt_addr();

    // SAFETY: we trust PerCPUPageMappingGuard::create_4k() to return a
    // valid pointer to a correctly mapped region of size PAGE_SIZE.
    unsafe {
        zero_mem_region(vaddr, vaddr + PAGE_SIZE);
    }

    Ok(())
}

/// # Safety
///
/// The caller must make sure that the physical addresses in `fw_meta` are safe to
/// write to without breaking Rust's memory model.
pub unsafe fn copy_tables_to_fw(
    fw_meta: &SevFWMetaData,
    kernel_region: &MemoryRegion<PhysAddr>,
) -> Result<(), SvsmError> {
    if let Some(addr) = fw_meta.cpuid_page {
        // SAFETY: caller must uphold the safety requirements
        unsafe { copy_cpuid_table_to_fw(addr) }?;
    }

    let secrets_page = fw_meta.secrets_page.ok_or(SvsmError::MissingSecrets)?;
    let caa_page = fw_meta.caa_page.ok_or(SvsmError::MissingCAA)?;

    // SAFETY: caller must uphold the safety requirements.
    unsafe {
        copy_secrets_page_to_fw(secrets_page, caa_page, kernel_region)?;
        zero_caa_page(caa_page)?;
    }

    Ok(())
}

pub fn prepare_fw_launch(fw_meta: &SevFWMetaData) -> Result<(), SvsmError> {
    assert!(fw_meta.caa_page.is_some());

    let caa = fw_meta.caa_page.unwrap();
    let vmsa = this_cpu().alloc_guest_vmsa()?;
    this_cpu_shared().update_guest_caa(caa);
    this_cpu().update_guest_mappings()?;

    PERCPU_VMSAS.register(vmsa, caa, 0, false)?;

    Ok(())
}

pub fn launch_fw(boot_params: &BootParams<'_>) -> Result<(), SvsmError> {
    let cpu = this_cpu();
    let mut vmsa_ref = cpu.guest_vmsa_ref();
    let vmsa_pa = vmsa_ref.vmsa_phys().unwrap();
    let vmsa = vmsa_ref.vmsa();

    boot_params.initialize_guest_vmsa(vmsa)?;

    log::info!("VMSA PA: {vmsa_pa:#x}");

    let sev_features = vmsa.sev_features;

    log::info!("Launching Firmware");
    with_current_ghcb(|ghcb| {
        ghcb.register_guest_vmsa(vmsa_pa, 0, GUEST_VMPL as u64, sev_features)
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_regions() {
        // `[start, end)` address pairs.
        type Regions = &'static [(usize, usize)];

        // (input, expected output)
        let cases: &[(Regions, Regions)] = &[
            // Empty
            (&[], &[]),
            // Single region
            (&[(0x1000, 0x3000)], &[(0x1000, 0x3000)]),
            // Regions separated by a gap are sorted but not merged
            (
                &[(0x5000, 0x6000), (0x1000, 0x2000), (0x3000, 0x4000)],
                &[(0x1000, 0x2000), (0x3000, 0x4000), (0x5000, 0x6000)],
            ),
            // Adjacent
            (&[(0x2000, 0x3000), (0x1000, 0x2000)], &[(0x1000, 0x3000)]),
            // Overlapping
            (&[(0x2000, 0x4000), (0x1000, 0x3000)], &[(0x1000, 0x4000)]),
            // Contained
            (&[(0x1000, 0x5000), (0x2000, 0x3000)], &[(0x1000, 0x5000)]),
            // Same start, in either order
            (&[(0x1000, 0x2000), (0x1000, 0x4000)], &[(0x1000, 0x4000)]),
            (&[(0x1000, 0x4000), (0x1000, 0x2000)], &[(0x1000, 0x4000)]),
            // Duplicates
            (&[(0x1000, 0x2000), (0x1000, 0x2000)], &[(0x1000, 0x2000)]),
            // A region contiguous with a merged region, but not with the
            // contained region before it
            (
                &[
                    (0x1000, 0x8000),
                    (0x2000, 0x3000),
                    (0x8000, 0x9000),
                    (0xa000, 0xb000),
                    (0xb000, 0xc000),
                ],
                &[(0x1000, 0x9000), (0xa000, 0xc000)],
            ),
        ];

        let region = |&(start, end): &(usize, usize)| {
            MemoryRegion::from_addresses(PhysAddr::new(start), PhysAddr::new(end))
        };
        for &(input, expected) in cases {
            let merged = merge_regions(input.iter().map(region));
            let expected = expected.iter().map(region).collect::<Vec<_>>();
            assert_eq!(merged, expected, "input {input:#x?}");
        }
    }
}
