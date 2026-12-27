// SPDX-License-Identifier: MIT
//
// Copyright (C) 2025 Red Hat, Inc.
//
// Author: Gerd Hoffmann <kraxel@redhat.com>

//! UEFI MM protocol implementation
//!
//! Process MM communication requests from edk2 firmware.
//!
//! Usually this request serialization format is used by edk2 for
//! communication between normal mode and management mode (MM for
//! short).
//!
//! This SVSM protocol is a thin wrapper to allow edk2 firmware send
//! those requests to the SVSM instead.  The actual request processing
//! is implemented by the virtfw_varstore crate.  The latter implements
//! the MM protocols needed to provide an UEFI variable store.

extern crate alloc;
use alloc::vec::Vec;
use bitfield_struct::bitfield;
use core::{
    mem::size_of,
    sync::atomic::{AtomicBool, Ordering},
};
use zerocopy::{Immutable, IntoBytes};

use virtfw_libefi::efivar::ids::SECURE_BOOT;
use virtfw_varstore::mm::core::{MmCoreHeader, core_request_dispatch};
use virtfw_varstore::store::EfiVarStore;

use crate::address::{Address, PhysAddr};
use crate::locking::SpinLock;
use crate::mm::guestmem::{copy_slice_to_guest, read_bytes_from_guest, read_from_guest};
use crate::mm::valid_phys_address;
use crate::protocols::RequestParams;
use crate::protocols::errors::SvsmReqError;

const SVSM_UEFI_MM_REQUEST: u32 = 1;

pub const UEFI_MM_PROTOCOL_VERSION_MIN: u32 = 1;
pub const UEFI_MM_PROTOCOL_VERSION_MAX: u32 = 1;

// current edk2 uses 64k
const UEFI_MM_BUFFER_LIMIT: usize = 256 * 1024;

static STORE: SpinLock<EfiVarStore> = SpinLock::new(EfiVarStore::new());
static SECUREBOOT_ENABLED: AtomicBool = AtomicBool::new(false);

fn check_buffer(addr: u64, size: usize) -> Result<(), SvsmReqError> {
    let paddr = PhysAddr::from(addr);
    if paddr.is_null() {
        return Err(SvsmReqError::invalid_parameter());
    }
    if !valid_phys_address(paddr) {
        return Err(SvsmReqError::invalid_address());
    }
    if paddr.page_offset() != 0 {
        return Err(SvsmReqError::invalid_address());
    }
    if size < size_of::<MmCoreHeader>() {
        return Err(SvsmReqError::invalid_parameter());
    }
    if size > UEFI_MM_BUFFER_LIMIT {
        return Err(SvsmReqError::invalid_parameter());
    }
    Ok(())
}

// process uefi mm request in passed buffer
fn uefi_mm_request(params: &RequestParams) -> Result<(), SvsmReqError> {
    let addr = params.rcx;
    let size = params.rdx as usize;

    // check buffer parameters
    check_buffer(addr, size)?;
    log::debug!("uefi mm buffer: 0x{addr:x} +0x{size:x}");

    let paddr = PhysAddr::from(addr);
    let mmcore = read_from_guest::<MmCoreHeader>(paddr)?;
    let boffset = size_of::<MmCoreHeader>();
    let bsize = mmcore.size as usize;
    if bsize > size - boffset {
        return Err(SvsmReqError::invalid_parameter());
    }

    let req = read_bytes_from_guest(paddr + boffset, bsize)?;
    let rsp = core_request_dispatch(&mut STORE.lock(), &mmcore.guid, &req);
    assert!(rsp.len() <= bsize);
    copy_slice_to_guest(&rsp, paddr + boffset)?;

    Ok(())
}

pub fn uefi_mm_protocol_request(
    request: u32,
    params: &mut RequestParams,
) -> Result<(), SvsmReqError> {
    match request {
        SVSM_UEFI_MM_REQUEST => uefi_mm_request(params),
        _ => Err(SvsmReqError::unsupported_call()),
    }
}

pub fn uefi_mm_protocol_init() -> Result<(), SvsmReqError> {
    let mut store = STORE.lock();

    #[cfg(feature = "secureboot")]
    {
        // hard coded configuration for now.
        store.enroll_pk_mgmt();
        store.enroll_kek_microsoft();
        store.enroll_db_microsoft_uefi();
        store.enroll_dbx_native();
    }

    // reset() drops all the *volatile* variables and recomputes
    // the status ones, like SecureBoot, from what is in the store.
    // This must run after the SB keys are enrolled: if no keys are
    // found the SecureBoot variable will not be set.
    // reset() doesn't affect the keys, as they are non-volatile.
    store.reset();

    // Latch the boot-time state before VMPL2 can modify the variable store.
    let secureboot = store
        .get(&SECURE_BOOT.into())
        .is_ok_and(|var| var.data() == [1]);
    SECUREBOOT_ENABLED.store(secureboot && !store.get_setup_mode(), Ordering::Relaxed);

    // In case a TPM is present, shim's fallback.efi will setup efi
    // boot variables then reboot.  This is not going to work until we
    // have persistence support for the UEFI variable store.  So turn
    // off that behaviour for now (via EFI variable).
    store.quirk_disable_shim_reboot(true);

    Ok(())
}

#[bitfield(u32)]
#[derive(IntoBytes, Immutable)]
pub struct UefiMmManifestFlags {
    // non-volatile uefi variables are written to persistent storage
    pub persistent_nv_vars: bool,
    // secure boot is enabled
    pub secureboot_enabled: bool,
    // secure boot databases ('db' + 'dbx') can be updated by the
    // guest (assuming proper pkcs7 signature of course).
    // This should only be set in case secure boot is enabled.
    pub secureboot_db_update: bool,

    #[bits(29)]
    _reserved: u32,
}

#[derive(IntoBytes, Immutable)]
#[repr(C, packed)]
struct UefiMmManifest {
    pub version: u32,
    pub flags: UefiMmManifestFlags,
}

pub fn uefi_mm_get_manifest() -> Result<Vec<u8>, SvsmReqError> {
    let flags = UefiMmManifestFlags::new()
        .with_persistent_nv_vars(false)
        .with_secureboot_enabled(SECUREBOOT_ENABLED.load(Ordering::Relaxed))
        .with_secureboot_db_update(false);
    let manifest = UefiMmManifest { version: 0, flags };

    Ok(manifest.as_bytes().to_vec())
}
