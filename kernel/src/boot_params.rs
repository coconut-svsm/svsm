// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation
//
// Author: Jon Lange (jlange@microsoft.com)

extern crate alloc;

use crate::acpi::tables::{ACPICPUInfo, ACPITable, load_acpi_cpu_info};
use crate::address::{Address, PhysAddr, VirtAddr};
use crate::error::SvsmError;
use crate::mm::alloc::free_multiple_pages;
use crate::mm::{PAGE_SIZE, PerCPUPageMappingGuard, TryPtr};
use crate::platform::{PageStateChangeOp, PageValidateOp, SVSM_PLATFORM, SevFWMetaData};
use crate::utils::{MemoryRegion, page_align_up, round_to_pages};
use alloc::vec::Vec;
use bootdefs::boot_params::BootParamBlock;
use bootdefs::boot_params::IgvmParamPage;
use bootdefs::boot_params::InitialGuestContext;
use core::mem::size_of;
use core::ops::Deref;
use core::ptr;
use core::slice;
use cpuarch::vmsa::VMSA;
use cpuarch::x86::EFERFlags;
use igvm_defs::{IGVM_VHS_MEMORY_MAP_ENTRY, IgvmEnvironmentInfo, MemoryMapEntryType};

const IGVM_MEMORY_ENTRIES_PER_PAGE: usize = PAGE_SIZE / size_of::<IGVM_VHS_MEMORY_MAP_ENTRY>();

#[derive(Clone, Debug)]
#[repr(C, align(64))]
pub struct IgvmMemoryMap {
    memory_map: [IGVM_VHS_MEMORY_MAP_ENTRY; IGVM_MEMORY_ENTRIES_PER_PAGE],
}

#[derive(Clone, Debug)]
pub struct BootParams<'a> {
    boot_param_block: &'a BootParamBlock,
    igvm_param_page: &'a IgvmParamPage,
    igvm_memory_map: &'a IgvmMemoryMap,
    igvm_cmdline: Option<&'a [u8]>,
    igvm_madt: &'a [u8],
    igvm_device_tree: &'a [u8],
    guest_context: Option<&'a InitialGuestContext>,
}

impl BootParams<'_> {
    /// # Safety
    /// The caller is responsible for ensuring that the supplied virtual
    /// address corresponds to an IGVM parameter block.
    pub unsafe fn new(addr: VirtAddr) -> Result<Self, SvsmError> {
        let param_block = Self::try_aligned_ref::<BootParamBlock>(addr)?;
        let param_page_address = addr + param_block.param_page_offset as usize;
        let param_page = Self::try_aligned_ref::<IgvmParamPage>(param_page_address)?;
        let memory_map_address = addr + param_block.memory_map_offset as usize;
        let memory_map = Self::try_aligned_ref::<IgvmMemoryMap>(memory_map_address)?;
        let madt_address = addr + param_block.madt_offset as usize;
        // SAFETY: the parameter block correctly describes the bounds of the
        // MADT.
        let madt = unsafe {
            slice::from_raw_parts(madt_address.as_ptr::<u8>(), param_block.madt_size as usize)
        };
        let dt_address = addr + param_block.dt_offset as usize;
        // SAFETY: the parameter block correctly describes the bounds of the device tree.
        let device_tree = unsafe {
            slice::from_raw_parts(dt_address.as_ptr::<u8>(), param_block.dt_size as usize)
        };

        let cmdline = if param_block.command_line_offset != 0 {
            // SAFETY: the parameter block correctly specifies the address of
            // the command line, which is limited to a single page.
            unsafe {
                let cmdline_address = addr + param_block.command_line_offset as usize;
                let bytes = slice::from_raw_parts(cmdline_address.as_ptr::<u8>(), PAGE_SIZE);
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let (cmdline, _) = bytes.split_at(end);
                Some(cmdline)
            }
        } else {
            None
        };

        let guest_context = if param_block.guest_context_offset != 0 {
            let offset = usize::try_from(param_block.guest_context_offset).unwrap();
            Some(Self::try_aligned_ref::<InitialGuestContext>(addr + offset)?)
        } else {
            None
        };

        Ok(Self {
            boot_param_block: param_block,
            igvm_param_page: param_page,
            igvm_memory_map: memory_map,
            igvm_madt: madt,
            igvm_device_tree: device_tree,
            igvm_cmdline: cmdline,
            guest_context,
        })
    }

    pub fn param_block(&self) -> &BootParamBlock {
        self.boot_param_block
    }

    pub fn as_byte_slice(&self) -> &[u8] {
        // SAFETY: the boot parameters are contiguous and the size is
        // correctly captured in the parameter block, so the underlying
        // memory can safely be interpreted as a byte stream.
        unsafe {
            let boot_params_addr = ptr::from_ref(self.boot_param_block) as usize;
            slice::from_raw_parts(boot_params_addr as *const u8, self.size())
        }
    }

    fn try_aligned_ref<'a, T>(addr: VirtAddr) -> Result<&'a T, SvsmError> {
        // SAFETY: we trust the caller to provide an address pointing to valid
        // memory which is not mutably aliased.
        unsafe { addr.aligned_ref::<T>().ok_or(SvsmError::Firmware) }
    }

    pub fn size(&self) -> usize {
        // Calculate the total size of the parameter area.  The
        // parameter area always begins at the kernel base
        // address.
        self.boot_param_block.param_area_size.try_into().unwrap()
    }

    pub fn find_kernel_region(&self) -> Result<MemoryRegion<PhysAddr>, SvsmError> {
        let kernel_base = PhysAddr::from(self.boot_param_block.kernel_base);
        let mut kernel_size = self.boot_param_block.kernel_min_size;

        // Check the untrusted hypervisor-provided memory map to see if the size of the kernel
        // should be adjusted. The base location and mimimum and maximum size specified by the
        // measured boot_param_block are still respected to ensure a malicious memory map cannot
        // cause the SVSM kernel to overlap anything important or be so small it causes weird
        // failures. But if the hypervisor gives a memory map entry of type HIDDEN that starts at
        // kernel_start, use the size of that entry as a guide. This allows the hypervisor to
        // adjust the size of the SVSM kernel to what it expects will be needed based on the
        // machine shape.
        if let Some(memory_map_region) = self.igvm_memory_map.memory_map.iter().find(|region| {
            region.entry_type == MemoryMapEntryType::HIDDEN
                && region.starting_gpa_page_number.try_into() == Ok(kernel_base.pfn())
        }) {
            let region_size_bytes = memory_map_region
                .number_of_pages
                .try_into()
                .unwrap_or(u32::MAX)
                .saturating_mul(PAGE_SIZE as u32);
            kernel_size = region_size_bytes.clamp(
                self.boot_param_block.kernel_min_size,
                self.boot_param_block.kernel_max_size,
            );
        }
        Ok(MemoryRegion::<PhysAddr>::new(
            kernel_base,
            kernel_size.try_into().unwrap(),
        ))
    }

    pub fn vmsa_in_kernel_range(&self) -> bool {
        self.boot_param_block.vmsa_in_kernel_range != 0
    }

    pub fn page_state_change_required(&self) -> bool {
        let environment_info = IgvmEnvironmentInfo::from(self.igvm_param_page.environment_info);
        environment_info.memory_is_shared()
    }

    pub fn get_memory_regions(&self) -> Result<Vec<MemoryRegion<PhysAddr>>, SvsmError> {
        // Count the number of memory entries present.  They must be
        // non-overlapping and strictly increasing.
        let mut number_of_entries = 0;
        let mut next_page_number = 0;
        for entry in self.igvm_memory_map.memory_map.iter() {
            if entry.number_of_pages == 0 {
                break;
            }
            if entry.starting_gpa_page_number < next_page_number {
                return Err(SvsmError::Firmware);
            }
            let next_supplied_page_number = entry.starting_gpa_page_number + entry.number_of_pages;
            if next_supplied_page_number < next_page_number {
                return Err(SvsmError::Firmware);
            }
            next_page_number = next_supplied_page_number;
            number_of_entries += 1;
        }

        // Now loop over the supplied entires and add a region for each
        // known type.
        let mut regions: Vec<MemoryRegion<PhysAddr>> = Vec::new();
        for entry in self
            .igvm_memory_map
            .memory_map
            .iter()
            .take(number_of_entries)
        {
            if entry.entry_type == MemoryMapEntryType::MEMORY {
                let starting_page: usize = entry.starting_gpa_page_number.try_into().unwrap();
                let number_of_pages: usize = entry.number_of_pages.try_into().unwrap();
                regions.push(MemoryRegion::new(
                    PhysAddr::new(starting_page * PAGE_SIZE),
                    number_of_pages * PAGE_SIZE,
                ));
            }
        }

        Ok(regions)
    }

    /// Returns the page-aligned region covering the guest memory map area, if
    /// the parameters include one.
    fn memory_map_region(&self) -> Option<MemoryRegion<PhysAddr>> {
        let fw_info = &self.boot_param_block.firmware;
        if fw_info.memory_map_size == 0 {
            return None;
        }
        // Guest memory map might not be page-aligned or page-sized.
        let gpa = PhysAddr::from(fw_info.memory_map_address as u64);
        let len = page_align_up(gpa.page_offset() + fw_info.memory_map_size as usize);
        Some(MemoryRegion::new(gpa.page_align(), len))
    }

    pub fn write_guest_memory_map(&self, map: &[MemoryRegion<PhysAddr>]) -> Result<(), SvsmError> {
        // If the parameters do not include a guest memory map area, then no
        // work is required.
        let Some(mem_map_region) = self.memory_map_region() else {
            return Ok(());
        };
        let fw_info = &self.boot_param_block.firmware;
        let mem_map_size = fw_info.memory_map_size as usize;

        // Map the guest memory map area into the address space.
        let mem_map_gpa = PhysAddr::from(fw_info.memory_map_address as u64);
        log::info!(
            "Filling guest IGVM memory map at {mem_map_gpa:#018x} size {mem_map_size:#018x}"
        );

        let mem_map_mapping =
            PerCPUPageMappingGuard::create(mem_map_region.start(), mem_map_region.end(), 0)?;
        let mem_map_va = mem_map_mapping.virt_addr();

        if self.boot_param_block.firmware.memory_map_prevalidated == 0 {
            // The guest expects the pages in the memory map to be treated like
            // host-provided IGVM parameters, which requires the pages to be
            // validated.  Since the memory was not declared as part of the
            // guest firmware image, the pages must be validated here.
            if self.page_state_change_required() {
                SVSM_PLATFORM.page_state_change(mem_map_region, PageStateChangeOp::Private)?;
            }

            let mem_map_va_region = MemoryRegion::new(mem_map_va, mem_map_region.len());
            // SAFETY: the virtual address region was created above to map the
            // specified physical address range and is therefore safe.
            unsafe {
                SVSM_PLATFORM
                    .validate_virtual_page_range(mem_map_va_region, PageValidateOp::Validate)?;
            }
        }

        // Calculate the maximum number of entries that can be inserted.
        let max_entries = mem_map_size / size_of::<IGVM_VHS_MEMORY_MAP_ENTRY>();
        // Return an error if an overflow occurs.
        if map.len() > max_entries {
            log::warn!(
                "Too many IGVM memory map entries ({}), max is {}",
                map.len(),
                max_entries
            );
            return Err(SvsmError::Firmware);
        }

        // Generate a guest pointer range to hold the memory map.
        let mem_map_addr = mem_map_va + mem_map_gpa.page_offset();
        let mem_map = TryPtr::<[IGVM_VHS_MEMORY_MAP_ENTRY]>::new(mem_map_addr, max_entries);

        for (i, entry) in map.iter().enumerate() {
            // SAFETY: mem_map_va points to newly mapped memory, whose physical
            // address is defined in the IGVM config; i < map.len() <= max_entries.
            unsafe {
                mem_map.write(
                    i,
                    IGVM_VHS_MEMORY_MAP_ENTRY {
                        starting_gpa_page_number: u64::from(entry.start()) / PAGE_SIZE as u64,
                        number_of_pages: (entry.len() / PAGE_SIZE) as u64,
                        entry_type: MemoryMapEntryType::default(),
                        flags: 0,
                        reserved: 0,
                    },
                )?;
            }
        }

        // Write a zero page count into the last entry to terminate the list.
        let index = map.len();
        if index < max_entries {
            // SAFETY: as above; index < max_entries == mem_map.len().
            unsafe {
                mem_map.write(
                    index,
                    IGVM_VHS_MEMORY_MAP_ENTRY {
                        starting_gpa_page_number: 0,
                        number_of_pages: 0,
                        entry_type: MemoryMapEntryType::default(),
                        flags: 0,
                        reserved: 0,
                    },
                )?;
            }
        }

        Ok(())
    }

    pub fn load_cpu_info(&self) -> Result<Vec<ACPICPUInfo>, SvsmError> {
        ACPITable::new(self.igvm_madt).and_then(|t| load_acpi_cpu_info(&t))
    }

    pub fn get_device_tree(&self) -> &[u8] {
        self.igvm_device_tree
    }

    pub fn should_launch_fw(&self) -> bool {
        self.boot_param_block.firmware.size != 0
    }

    fn get_cmdline_parameter(&self, param: &[u8]) -> Option<&[u8]> {
        let cmdline = self.igvm_cmdline?;
        for argument in cmdline.split(|&b| b == b' ') {
            if let Some(value) = argument.strip_prefix(param) {
                return Some(value);
            }
        }
        None
    }

    fn param_as_u32(param: &[u8]) -> Option<u32> {
        let mut val: u32 = 0;
        for b in param.iter() {
            if (*b < b'0') || (*b > b'9') {
                return None;
            }
            val = val.checked_mul(10)?.checked_add((*b - b'0') as u32)?;
        }
        Some(val)
    }

    pub fn debug_serial_port(&self) -> u16 {
        let comport = self
            .get_cmdline_parameter(b"CONSOLEPORT=")
            .and_then(Self::param_as_u32);
        match comport {
            Some(2) => 0x2f8,
            Some(3) => 0x3e8,
            Some(4) => 0x2e8,
            // All invalid port numbers are treated as COM1.
            _ => 0x3f8,
        }
    }

    /// Host vsock port used to connect to the attestation proxy.
    #[cfg(feature = "attest")]
    pub fn attestation_vsock_port(&self) -> Option<u32> {
        self.get_cmdline_parameter(b"ATTESTATIONPORT=")
            .and_then(Self::param_as_u32)
    }

    pub fn get_fw_metadata(&self) -> Option<SevFWMetaData> {
        if !self.should_launch_fw() {
            return None;
        }

        let mut fw_meta = SevFWMetaData::new();

        if self.boot_param_block.firmware.caa_page != 0 {
            fw_meta.caa_page = Some(PhysAddr::new(
                self.boot_param_block.firmware.caa_page.try_into().unwrap(),
            ));
        }

        if self.boot_param_block.firmware.secrets_page != 0 {
            fw_meta.secrets_page = Some(PhysAddr::new(
                self.boot_param_block
                    .firmware
                    .secrets_page
                    .try_into()
                    .unwrap(),
            ));
        }

        if self.boot_param_block.firmware.cpuid_page != 0 {
            fw_meta.cpuid_page = Some(PhysAddr::new(
                self.boot_param_block
                    .firmware
                    .cpuid_page
                    .try_into()
                    .unwrap(),
            ));
        }

        let preval_count = self.boot_param_block.firmware.prevalidated_count as usize;
        for preval in self
            .boot_param_block
            .firmware
            .prevalidated
            .iter()
            .take(preval_count)
        {
            let base = PhysAddr::from(preval.base as usize);
            fw_meta.add_valid_mem(base, preval.size as usize);
        }

        Some(fw_meta)
    }

    pub fn get_fw_regions(&self) -> Vec<MemoryRegion<PhysAddr>> {
        assert!(self.should_launch_fw());

        let mut regions = Vec::new();
        let fw_info = &self.boot_param_block.firmware;

        if fw_info.in_low_memory != 0 {
            // Add the lowmem region to the firmware region list so
            // permissions can be granted to the guest VMPL for that range.
            regions.push(MemoryRegion::from_addresses(
                PhysAddr::from(0u64),
                PhysAddr::from(fw_info.start as u64),
            ));
        }

        let fw_region =
            MemoryRegion::new(PhysAddr::new(fw_info.start as usize), fw_info.size as usize);
        regions.push(fw_region);

        // If this firmware expects an IGVM memory map but the IGVM memory
        // map is not within any of the firmware GPA ranges, then add the IGVM
        // memory map to the set of firmware regions.
        if fw_info.memory_map_size != 0 {
            let map_region = MemoryRegion::new(
                PhysAddr::from(fw_info.memory_map_address as u64),
                fw_info.memory_map_size as usize,
            );
            // Scan all the firmware regions to determine whether any of them
            // contain the memory map.  If not, the memory map should be added
            // separately.
            if !regions.iter().any(|region| {
                if region.contains_region(&map_region) {
                    true
                } else {
                    // A properly constructed image should never place the
                    // memory map partially inside and partially outside of the
                    // firmware region, so reject such a case to prevent
                    // overlapping firmware regions.
                    assert!(!region.overlap(&map_region));
                    false
                }
            }) {
                regions.push(map_region);
            }
        }

        regions
    }

    pub fn fw_in_low_memory(&self) -> bool {
        self.boot_param_block.firmware.in_low_memory != 0
    }

    pub fn initialize_guest_vmsa(&self, vmsa: &mut VMSA) -> Result<(), SvsmError> {
        let Some(guest_context) = self.guest_context else {
            return Ok(());
        };

        // Copy the specified registers into the VMSA.
        vmsa.cr0 = guest_context.cr0;
        vmsa.cr3 = guest_context.cr3;
        vmsa.cr4 = guest_context.cr4;
        vmsa.efer = guest_context.efer;
        vmsa.rip = guest_context.rip;
        vmsa.rax = guest_context.rax;
        vmsa.rcx = guest_context.rcx;
        vmsa.rdx = guest_context.rdx;
        vmsa.rbx = guest_context.rbx;
        vmsa.rsp = guest_context.rsp;
        vmsa.rbp = guest_context.rbp;
        vmsa.rsi = guest_context.rsi;
        vmsa.rdi = guest_context.rdi;
        vmsa.r8 = guest_context.r8;
        vmsa.r9 = guest_context.r9;
        vmsa.r10 = guest_context.r10;
        vmsa.r11 = guest_context.r11;
        vmsa.r12 = guest_context.r12;
        vmsa.r13 = guest_context.r13;
        vmsa.r14 = guest_context.r14;
        vmsa.r15 = guest_context.r15;
        vmsa.gdt.base = guest_context.gdt_base;
        vmsa.gdt.limit = guest_context.gdt_limit;

        // If a non-zero code selector is specified, then set the code
        // segment attributes based on EFER.LMA.
        if guest_context.code_selector != 0 {
            vmsa.cs.selector = guest_context.code_selector;
            let efer_lma = EFERFlags::LMA;
            if (vmsa.efer & efer_lma.bits()) != 0 {
                vmsa.cs.flags = 0xA9B;
            } else {
                vmsa.cs.flags = 0xC9B;
                vmsa.cs.limit = 0xFFFFFFFF;
            }
        }

        let efer_svme = EFERFlags::SVME;
        vmsa.efer &= !efer_svme.bits();

        // If a non-zero data selector is specified, then modify the data
        // segment attributes to be compatible with protected mode.
        if guest_context.data_selector != 0 {
            vmsa.ds.selector = guest_context.data_selector;
            vmsa.ds.flags = 0xA93;
            vmsa.ds.limit = 0xFFFFFFFF;
            vmsa.ss = vmsa.ds;
            vmsa.es = vmsa.ds;
            vmsa.fs = vmsa.ds;
            vmsa.gs = vmsa.ds;
        }

        // Configure vTOM if requested.
        let vtom = self.boot_param_block.firmware.vtom;
        if vtom != 0 {
            vmsa.vtom = vtom;
            vmsa.sev_features |= 2; // VTOM feature
        }

        Ok(())
    }

    pub fn use_alternate_injection(&self) -> bool {
        self.boot_param_block.use_alternate_injection != 0
    }

    pub fn has_qemu_testdev(&self) -> bool {
        self.boot_param_block.has_qemu_testdev != 0
    }

    pub fn has_test_iorequests(&self) -> bool {
        self.boot_param_block.has_test_iorequests != 0
    }
}

/// `IgvmBox` is a `Box`-type object that tracks the allocation lifetime of the
/// IGVM parameters.  This is implemented separately from `PageBox` because
/// unlike normal heap allocations, the IGVM parameters are allocated as a
/// sequence of single pages, and thus cannot be freed in a single operation.
#[derive(Debug)]
pub struct BootParamBox<'a> {
    vaddr: VirtAddr,
    boot_params: BootParams<'a>,
}

impl BootParamBox<'_> {
    /// # Safety
    /// The caller is responsible for ensuring that the supplied virtual
    /// address corresponds to an IGVM parameter block.
    pub unsafe fn new(vaddr: VirtAddr) -> Result<Self, SvsmError> {
        // SAFETY: the caller guarantees the correctness of the virtual
        // address.
        unsafe { BootParams::new(vaddr) }.map(|boot_params| Self { vaddr, boot_params })
    }
}

impl<'a> Deref for BootParamBox<'a> {
    type Target = BootParams<'a>;
    fn deref(&self) -> &BootParams<'a> {
        &self.boot_params
    }
}

impl Drop for BootParamBox<'_> {
    fn drop(&mut self) {
        let page_count = round_to_pages(self.boot_params.boot_param_block.param_area_size as usize);
        free_multiple_pages(self.vaddr, page_count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bootdefs::boot_params::GuestFwInfoBlock;
    use zerocopy::FromZeros;

    #[test]
    fn test_get_cmdline_parameter() {
        let param_block = BootParamBlock::default();
        let param_page = IgvmParamPage::default();
        let memory_map = IgvmMemoryMap {
            memory_map: [IGVM_VHS_MEMORY_MAP_ENTRY::new_zeroed(); IGVM_MEMORY_ENTRIES_PER_PAGE],
        };
        let mut boot_params = BootParams {
            boot_param_block: &param_block,
            igvm_param_page: &param_page,
            igvm_memory_map: &memory_map,
            igvm_cmdline: None,
            igvm_madt: &[],
            igvm_device_tree: &[],
            guest_context: None,
        };
        assert_eq!(boot_params.get_cmdline_parameter(b"foobar="), None);

        let cases: &[(&[u8], Option<&[u8]>)] = &[
            (b"", None),
            (b"xfoobar=value", None),
            (b"foobar_extra=value", None),
            (b"other=foobar=value", None),
            (b"foobar", None),
            (b"foobar=value", Some(b"value")),
            (b"xfoobar=wrong foobar=value", Some(b"value")),
            (b"  other=value   foobar=value  next=value ", Some(b"value")),
            (b"foobar=first foobar=second", Some(b"first")),
            (b"foobar=", Some(b"")),
        ];
        for &(cmdline, expected) in cases {
            boot_params.igvm_cmdline = Some(cmdline);
            assert_eq!(boot_params.get_cmdline_parameter(b"foobar="), expected);
        }
    }

    #[test]
    fn test_memory_map_region() {
        let param_page = IgvmParamPage::default();
        let memory_map = IgvmMemoryMap {
            memory_map: [IGVM_VHS_MEMORY_MAP_ENTRY::new_zeroed(); IGVM_MEMORY_ENTRIES_PER_PAGE],
        };

        // (address, size) -> (start, len)
        let cases = [
            ((0x1000, 0), None),
            ((0x1000, 0x1000), Some((0x1000, 0x1000))),
            ((0x1000, 0x800), Some((0x1000, 0x1000))),
            ((0x1000, 0x1800), Some((0x1000, 0x2000))),
            ((0x1800, 0x800), Some((0x1000, 0x1000))),
            ((0x1800, 0x1000), Some((0x1000, 0x2000))),
            ((0x1ff0, 0x20), Some((0x1000, 0x2000))),
        ];
        for ((address, size), expected) in cases {
            let param_block = BootParamBlock {
                firmware: GuestFwInfoBlock {
                    memory_map_address: address,
                    memory_map_size: size,
                    ..Default::default()
                },
                ..Default::default()
            };
            let boot_params = BootParams {
                boot_param_block: &param_block,
                igvm_param_page: &param_page,
                igvm_memory_map: &memory_map,
                igvm_cmdline: None,
                igvm_madt: &[],
                igvm_device_tree: &[],
                guest_context: None,
            };
            let region = boot_params
                .memory_map_region()
                .map(|region| (usize::from(region.start()), region.len()));
            assert_eq!(region, expected, "address {address:#x} size {size:#x}");
        }
    }
}
