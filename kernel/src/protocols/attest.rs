// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025  Hewlett Packard Enterprise Development LP
// Copyright (c) 2025 Coconut-SVSM Authors
//

//! Attest protocol implementation

extern crate alloc;

use crate::address::{Address, PhysAddr};
use crate::crypto::sha512_digest;
use crate::error::SvsmError;
use crate::greq::services::get_extended_report;
use crate::greq::{
    pld_report::{SnpReportRequest, SnpReportResponse},
    services::get_regular_report,
};
use crate::mm::guestmem::{copy_slice_to_guest, read_bytes_from_guest, read_from_guest};
#[cfg(feature = "uefivars")]
use crate::protocols::uefivars::uefi_mm_get_manifest;
use crate::protocols::{RequestParams, errors::SvsmReqError};
use crate::utils::MemoryRegion;
#[cfg(feature = "vtpm")]
use crate::vtpm::vtpm_get_manifest;

use crate::sev::ghcb::GhcbError;
use crate::types::PAGE_SHIFT;
use alloc::{boxed::Box, vec::Vec};
use cocoon_tpm_crypto::CryptoError;
use cocoon_tpm_utils_common::io_slices::{BuffersSliceIoSlicesIter, IoSlicesIterCommon as _};
use uuid::{Uuid, uuid};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes, KnownLayout};

pub const ATTEST_PROTOCOL_VERSION_MIN: u32 = 1;
pub const ATTEST_PROTOCOL_VERSION_MAX: u32 = 1;

const SERVICES_MANIFEST_GUID: Uuid = uuid!("63849ebb-3d92-4670-a1ff-58f9c94b87bb");
const GUID_HEADER_ENTRY_SIZE: usize = 24;
const SVSM_ATTEST_SERVICES: u32 = 0;
const SVSM_ATTEST_SINGLE_SERVICE: u32 = 1;

#[cfg(feature = "vtpm")]
const SVSM_ATTEST_VTPM_GUID: Uuid = uuid!("c476f1eb-0123-45a5-9641-b4e7dde5bfe3");
#[cfg(feature = "uefivars")]
const SVSM_ATTEST_UEFI_MM_GUID: Uuid = uuid!("a4453a59-9e1b-4787-a033-1986d6adbe55");

// According to
// https://github.com/torvalds/linux/blob/155a3c003e555a7300d156a5252c004c392ec6b0/drivers/virt/coco/sev-guest/sev-guest.c#L370
// https://github.com/torvalds/linux/blob/155a3c003e555a7300d156a5252c004c392ec6b0/include/linux/psp-sev.h#L17
// the maximum size of the certificate buffer is 0x4000 bytes (16K).
// Could not find the  maximum size of the certificate buffer in the
// "Secure VM Service Module for SEV-SNP Guests, Revision 1.0",
// "SEV Secure Nested Paging Firmware ABI Specification, Revision 1.58"
// or "SEV-ES Guest-Hypervisor Communication Block Standardization, Revision 2.04"
// If future specifications update the maximum certificate buffer size, update the
// MAX_CERTIFICATE_SIZE constant below to match the new value.
const MAX_CERTIFICATE_SIZE: usize = 0x4000;

// Attest services operation structure, as defined in Table 11 of Secure VM Service Module for
// SEV-SNP Guests 58019 Rev, 1.00 July 2023
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Clone, Copy, Debug)]
pub struct AttestServicesOp {
    report_gpa: u64,
    report_size: u32,
    reserved_1: [u8; 4],
    nonce_gpa: u64,
    nonce_size: u16,
    reserved_2: [u8; 6],
    manifest_gpa: u64,
    manifest_size: u32,
    reserved_3: [u8; 4],
    certificate_gpa: u64,
    certificate_size: u32,
    reserved_4: [u8; 4],
}

impl AttestServicesOp {
    fn check_valid(&self) -> Result<(), SvsmReqError> {
        if !self.is_reserved_clear() {
            Err(SvsmReqError::invalid_parameter())
        } else {
            Ok(())
        }
    }

    /// Read from guest memory and validate the request
    pub fn try_from_guest(paddr: PhysAddr) -> Result<Self, SvsmReqError> {
        let ops = read_from_guest::<Self>(paddr).map_err(|_| SvsmReqError::invalid_parameter())?;
        ops.check_valid()?;
        Ok(ops)
    }

    /// Checks if reserved fields are all set to zero
    pub fn is_reserved_clear(&self) -> bool {
        self.reserved_1.iter().all(|&x| x == 0)
            && self.reserved_2.iter().all(|&x| x == 0)
            && self.reserved_3.iter().all(|&x| x == 0)
            && self.reserved_4.iter().all(|&x| x == 0)
    }

    /// Returns the nonce
    pub fn get_nonce(&self) -> Result<Vec<u8>, SvsmReqError> {
        // Check that nonce is the right size and doesn't cross a page boundary.
        // Nonce i.e. REPORT_DATA is 64 bytes per Table 22 of
        // "SEV Secure Nested Paging Firmware ABI Specification, Revision 1.57"
        let gpa = PhysAddr::from(self.nonce_gpa);
        let nonce_size = self.nonce_size.into();
        if nonce_size != 64 || gpa.crosses_page(nonce_size) {
            return Err(SvsmReqError::invalid_parameter());
        }

        read_bytes_from_guest(gpa, nonce_size).map_err(|_| SvsmReqError::invalid_parameter())
    }

    /// Returns the manifest buffer gpa and size
    /// Checks if gpa is page aligned and valid.
    /// Manifest buffer size can be greater than 4k, so it can cross page boundary.
    pub fn get_manifest_region(&self) -> Result<MemoryRegion<PhysAddr>, SvsmReqError> {
        let gpa = PhysAddr::from(self.manifest_gpa);
        let size =
            usize::try_from(self.manifest_size).map_err(|_| SvsmReqError::invalid_parameter())?;
        if !gpa.is_page_aligned() {
            return Err(SvsmReqError::invalid_parameter());
        }

        // Make sure the region is valid
        let region = MemoryRegion::checked_new(gpa, size).ok_or(SvsmReqError::invalid_address())?;
        Ok(region)
    }

    /// Returns the report buffer gpa and size
    /// Checks if gpa is page aligned and valid.
    /// Report buffer size can be greater than 4k, so it can cross page boundary.
    pub fn get_report_region(&self) -> Result<MemoryRegion<PhysAddr>, SvsmReqError> {
        let gpa = PhysAddr::from(self.report_gpa);
        let size =
            usize::try_from(self.report_size).map_err(|_| SvsmReqError::invalid_parameter())?;
        if !gpa.is_page_aligned() {
            return Err(SvsmReqError::invalid_parameter());
        }

        // Make sure the region is valid
        let region = MemoryRegion::checked_new(gpa, size).ok_or(SvsmReqError::invalid_address())?;
        Ok(region)
    }

    /// Returns an optional MemoryRegion describing the certificate buffer.
    ///
    /// Behaviour:
    /// - certificate_size == 0 -> Ok(None)
    ///   (caller did not request certificates / extended report)
    /// - 0 < certificate_size <= MAX_CERTIFICATE_SIZE and certificate_gpa page aligned
    ///   -> Ok(Some(MemoryRegion))
    /// - Otherwise -> Err(SvsmReqError::invalid_parameter())
    ///
    /// Notes:
    /// - Buffer may span multiple pages but must be physically contiguous.
    /// - Buffer GPA must be page aligned.
    /// - Size is capped at MAX_CERTIFICATE_SIZE (0x4000 bytes).
    pub fn get_certificate_region(&self) -> Result<Option<MemoryRegion<PhysAddr>>, SvsmReqError> {
        let size = usize::try_from(self.certificate_size)
            .map_err(|_| SvsmReqError::invalid_parameter())?;

        // If size is 0, the certificate buffer is not present.
        // This is valid and shall not return an error.
        // It is used to indicate that the user does not want an extended attestation
        // that returns certificates.
        if size == 0 {
            return Ok(None);
        }

        // Ensure that size is not greater than MAX_CERTIFICATE_SIZE
        if size > MAX_CERTIFICATE_SIZE {
            return Err(SvsmReqError::invalid_parameter());
        }

        let gpa = PhysAddr::from(self.certificate_gpa);
        if !gpa.is_page_aligned() {
            return Err(SvsmReqError::invalid_parameter());
        }

        // Make sure the region is valid
        let region = MemoryRegion::checked_new(gpa, size).ok_or(SvsmReqError::invalid_address())?;

        Ok(Some(region))
    }

    /// Returns true if an extended report is requested
    /// Extended report is requested by providing a certificate buffer gpa and
    /// providing a non-zero certificate buffer size.
    pub fn is_extended_report(&self) -> Result<bool, SvsmReqError> {
        // If certificate buffer size is greater than 0, it is an extended report.
        // else it is a regular report.
        let size = usize::try_from(self.certificate_size)
            .map_err(|_| SvsmReqError::invalid_parameter())?;
        Ok(size > 0)
    }
}

// Compile-time ABI layout guard: any change to field order or padding that
// breaks the wire format with the guest will be caught here.
const _: () = assert!(
    core::mem::offset_of!(AttestServicesOp, report_gpa) == 0x00
        && core::mem::offset_of!(AttestServicesOp, report_size) == 0x08
        && core::mem::offset_of!(AttestServicesOp, reserved_1) == 0x0c
        && core::mem::offset_of!(AttestServicesOp, nonce_gpa) == 0x10
        && core::mem::offset_of!(AttestServicesOp, nonce_size) == 0x18
        && core::mem::offset_of!(AttestServicesOp, reserved_2) == 0x1a
        && core::mem::offset_of!(AttestServicesOp, manifest_gpa) == 0x20
        && core::mem::offset_of!(AttestServicesOp, manifest_size) == 0x28
        && core::mem::offset_of!(AttestServicesOp, reserved_3) == 0x2c
        && core::mem::offset_of!(AttestServicesOp, certificate_gpa) == 0x30
        && core::mem::offset_of!(AttestServicesOp, certificate_size) == 0x38
        && core::mem::offset_of!(AttestServicesOp, reserved_4) == 0x3c
        && core::mem::size_of::<AttestServicesOp>() == 0x40
);

#[derive(Clone)]
struct GuidTableEntry {
    guid: uuid::Uuid,
    data: Vec<u8>,
}

struct GuidTable {
    entries: Vec<GuidTableEntry>,
}

impl GuidTable {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    #[cfg(any(feature = "vtpm", feature = "uefivars"))]
    fn push(&mut self, guid: uuid::Uuid, data: Vec<u8>) {
        self.entries.push(GuidTableEntry { guid, data })
    }

    fn header_size(&self) -> usize {
        // The services manifest header is 24 bytes, followed by 24 bytes for each entry.
        (1 + self.entries.len()) * GUID_HEADER_ENTRY_SIZE
    }

    /// Returns how many bytes the wire ABI representation takes.
    fn len(&self) -> usize {
        let init = self.header_size();
        self.entries
            .iter()
            .fold(init, |acc, entry| acc + entry.data.len())
    }

    // Writes the GuidTable contents at the end of `data` or returns an error.
    fn to_vec(&self) -> Result<Vec<u8>, SvsmError> {
        let length = self.len();
        let mut data: Vec<u8> = Vec::with_capacity(length);
        data.extend_from_slice(&SERVICES_MANIFEST_GUID.to_bytes_le());
        data.extend_from_slice(&(length as u32).to_le_bytes());
        data.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());

        let mut data_cursor = self.header_size() as u32;
        self.entries.iter().for_each(|entry| {
            data.extend_from_slice(&entry.guid.to_bytes_le());
            data.extend_from_slice(&data_cursor.to_le_bytes());
            data.extend_from_slice(&(entry.data.len() as u32).to_le_bytes());
            data_cursor += entry.data.len() as u32;
        });
        self.entries
            .iter()
            .for_each(|entry| data.extend_from_slice(entry.data.as_slice()));
        Ok(data)
    }
}

// Attest Single Service Operation structure, as defined in
// Table 13 of Secure VM Service Module for SEV-SNP Guests
// 58019 Rev. 1.00 July 2023
#[repr(C, packed)]
#[derive(FromBytes, IntoBytes, Immutable, KnownLayout, Clone, Copy, Debug)]
pub struct AttestSingleServiceOp {
    op: AttestServicesOp,
    guid: [u8; 16],
    manifest_ver: u32,
    reserved_5: [u8; 4],
}

impl AttestSingleServiceOp {
    fn check_valid(&self) -> Result<(), SvsmReqError> {
        if self.is_reserved_clear() && self.is_manifest_version_valid() {
            Ok(())
        } else {
            Err(SvsmReqError::invalid_parameter())
        }
    }

    /// Read from guest memory and validate the request
    pub fn try_from_guest(paddr: PhysAddr) -> Result<Self, SvsmReqError> {
        let ops = read_from_guest::<Self>(paddr).map_err(|_| SvsmReqError::invalid_parameter())?;
        ops.check_valid()?;
        Ok(ops)
    }

    /// Checks if reserved fields are all set to zero
    pub fn is_reserved_clear(&self) -> bool {
        self.op.is_reserved_clear() && self.reserved_5.iter().all(|&x| x == 0)
    }

    /// Returns the nonce
    pub fn get_nonce(&self) -> Result<Vec<u8>, SvsmReqError> {
        self.op.get_nonce()
    }

    /// Returns the manifest buffer gpa and size
    /// Checks if gpa is page aligned and valid.
    /// Manifest buffer size can be greater than 4k, so it can cross page boundary.
    pub fn get_manifest_region(&self) -> Result<MemoryRegion<PhysAddr>, SvsmReqError> {
        self.op.get_manifest_region()
    }

    /// Returns the report buffer gpa and size
    /// Checks if gpa is page aligned and valid.
    /// Report buffer size can be greater than 4k, so it can cross page boundary.
    pub fn get_report_region(&self) -> Result<MemoryRegion<PhysAddr>, SvsmReqError> {
        self.op.get_report_region()
    }

    pub fn get_manifest_version(&self) -> u32 {
        self.manifest_ver
    }

    fn is_manifest_version_valid(&self) -> bool {
        // Currently only manifest version 0 is supported
        self.manifest_ver == 0
    }

    /// Returns the guid
    pub fn get_guid(&self) -> uuid::Uuid {
        Uuid::from_bytes_le(self.guid)
    }

    /// See [`AttestServicesOp::get_certificate_region`] for details.
    pub fn get_certificate_region(&self) -> Result<Option<MemoryRegion<PhysAddr>>, SvsmReqError> {
        self.op.get_certificate_region()
    }

    /// See [`AttestServicesOp::is_extended_report`] for details.
    pub fn is_extended_report(&self) -> Result<bool, SvsmReqError> {
        self.op.is_extended_report()
    }
}

// Compile-time ABI layout guard for the extended single-service structure
// that wraps AttestServicesOp.
const _: () = assert!(
    core::mem::offset_of!(AttestSingleServiceOp, op) == 0x00
        && core::mem::offset_of!(AttestSingleServiceOp, guid) == 0x40
        && core::mem::offset_of!(AttestSingleServiceOp, manifest_ver) == 0x50
        && core::mem::offset_of!(AttestSingleServiceOp, reserved_5) == 0x54
        && core::mem::size_of::<AttestSingleServiceOp>() == 0x58
);

fn get_attestation_report_standard(nonce: &[u8]) -> Result<Box<SnpReportResponse>, SvsmReqError> {
    let mut resp = SnpReportResponse::new_box_zeroed()
        .map_err(|_| SvsmReqError::FatalError(SvsmError::Mem))?;
    let resp_buffer = resp.as_mut_bytes();
    // Cast error is infallibly discarded.
    let (report_req, _) = SnpReportRequest::mut_from_prefix(resp_buffer)
        .map_err(|_| SvsmReqError::invalid_parameter())?;
    // Zero initialized, so
    // vmpl=0
    // flags=0: Use VLEK if installed, otherwise VCEK.
    report_req.user_data = nonce
        .try_into()
        .map_err(|_| SvsmReqError::invalid_parameter())?;
    let _response_size = get_regular_report(resp_buffer)?;

    Ok(resp)
}

fn get_attestation_report_extended(
    nonce: &[u8],
) -> Result<(Box<SnpReportResponse>, Box<[u8; MAX_CERTIFICATE_SIZE]>), SvsmReqError> {
    let mut resp = SnpReportResponse::new_box_zeroed()
        .map_err(|_| SvsmReqError::FatalError(SvsmError::Mem))?;
    let resp_buffer = resp.as_mut_bytes();
    // Cast error is infallibly discarded.
    let (report_req, _) = SnpReportRequest::mut_from_prefix(resp_buffer)
        .map_err(|_| SvsmReqError::invalid_parameter())?;

    // Extended report requires a certificate buffer.
    // Allocate a zero initialized buffer for certificates.
    // MAX_CERTIFICATE_SIZE is defined as 0x4000 bytes (16k).
    let mut certs = <[u8; MAX_CERTIFICATE_SIZE]>::new_box_zeroed()
        .map_err(|_| SvsmReqError::FatalError(SvsmError::Mem))?;
    let certs_buffer = certs.as_mut_bytes();

    // Zero initialized, so
    // vmpl=0
    // flags=0: Use VLEK if installed, otherwise VCEK.
    report_req.user_data = nonce
        .try_into()
        .map_err(|_| SvsmReqError::invalid_parameter())?;

    let _response_size = get_extended_report(resp_buffer, certs_buffer)?;

    Ok((resp, certs))
}

fn write_attestation_report(
    manifest: &[u8],
    report: &[u8],
    certs: Option<&[u8]>,
    ops: &AttestServicesOp,
    params: &mut RequestParams,
) -> Result<(), SvsmReqError> {
    // Get guest physical addresses to copy data to.
    let manifest_region = ops.get_manifest_region()?;
    let report_region = ops.get_report_region()?;
    let cert_region = ops.get_certificate_region()?;

    // According to "SEV-ES Guest-Hypervisor Communication Block Standardization, Revision 2.04"
    // the initial 24 bytes of the certificate buffer is the certificate header and will be all zeros
    // if there is no certificate returned. Treat "the guest did not supply a buffer" and "the host
    // did not supply a certificate" equally.
    let certs = match (cert_region.as_ref(), certs) {
        (Some(_), Some(data)) if data.get(..24).is_some_and(|h| h != [0u8; 24]) => Some(data),
        _ => None,
    };

    // Write output registers. The guest relies on these to resize its
    // provided buffers if they are too small.
    params.rcx = manifest.len() as u64;
    params.rdx = certs.as_ref().map_or(0, |certs| certs.len() as u64);
    params.r8 = report.len() as u64;

    // Now check that data fits in the guest buffers. Return the error required by the
    // spec and let the guest resize the buffer and call again.
    if manifest.len() > manifest_region.len() {
        return Err(SvsmReqError::invalid_parameter());
    }
    if report.len() > report_region.len() {
        return Err(SvsmReqError::invalid_parameter());
    }
    if let (Some(region), Some(data)) = (cert_region.as_ref(), certs) {
        if data.len() > region.len() {
            return Err(SvsmReqError::invalid_parameter());
        }
    }

    // All sizes match, copy data to guest
    copy_slice_to_guest(report, report_region.start())?;
    copy_slice_to_guest(manifest, manifest_region.start())?;
    if let (Some(region), Some(data)) = (cert_region, certs) {
        copy_slice_to_guest(data, region.start())?;
    }

    Ok(())
}

fn get_attestation_report(
    hash: &[u8],
    manifest: &[u8],
    params: &mut RequestParams,
    ops: &AttestServicesOp,
) -> Result<(), SvsmReqError> {
    let (resp, certs) = if ops.is_extended_report()? {
        // If the report is an extended report, it means that the caller requested a certificate.
        // Get extended attestation report from PSP with Sha512(nonce||manifest) as REPORT_DATA.
        // Handle SvsmReqError::FatalError(SvsmError::Ghcb(GhcbError::VmgexitError(certs_buffer_size,psp_rc,)))
        // from the PSP indicating that the certificate buffer is too small.
        // The required size (in 4 KB pages) is in certs_buffer_size.
        // Per SVSM spec, return required size (in bytes) in rdx register and raise an error.
        match get_attestation_report_extended(hash) {
            Ok((resp, certs)) => (resp, Some(certs)),
            Err(SvsmReqError::FatalError(SvsmError::Ghcb(GhcbError::VmgexitError(
                certs_buffer_size,
                _psp_rc,
            )))) => {
                // The PSP returned an error code indicating that the buffer size is too small.
                // The required size is in certs_buffer_size but specified as number of 4 KB pages.
                // Per SVSM spec, return required size (in bytes) in rdx and raise an error
                params.rdx = certs_buffer_size << PAGE_SHIFT;
                params.rcx = manifest.len() as u64;
                return Err(SvsmReqError::invalid_parameter());
            }
            Err(e) => return Err(e),
        }
    } else {
        // Get attestation standard report from PSP with Sha512(nonce||manifest) as REPORT_DATA.
        let resp = get_attestation_report_standard(hash)?;
        (resp, None)
    };

    write_attestation_report(
        manifest,
        resp.report.as_bytes(),
        certs.as_deref().map(|b| b.as_bytes()),
        ops,
        params,
    )
}

/// Map a hash [`CryptoError`] to a [`SvsmError`].
///
/// A memory allocation failure is not the requesting guest's fault and must
/// not surface as an invalid request, so it maps to [`SvsmError::Mem`],
/// which propagates to the guest as a fatal error. Any other failure
/// indicates a problem with the digest computation itself and maps to
/// [`SvsmError::NotSupported`].
fn hash_error(err: CryptoError) -> SvsmError {
    match err {
        CryptoError::MemoryAllocationFailure => SvsmError::Mem,
        _ => SvsmError::NotSupported,
    }
}

#[cfg(any(feature = "vtpm", feature = "uefivars"))]
fn attest_single_service(
    manifest: &[u8],
    params: &mut RequestParams,
    ops: &AttestSingleServiceOp,
) -> Result<(), SvsmReqError> {
    let nonce = ops.get_nonce()?;

    // Hash nonce and manifest per page 29 of
    // "Secure VM Service Module for SEV-SNP Guests 58019 Rev. 1.00".
    let hash = sha512_digest(
        BuffersSliceIoSlicesIter::new(&[nonce.as_slice(), manifest]).map_infallible_err(),
    )
    .map_err(hash_error)?;

    get_attestation_report(hash.as_slice(), manifest, params, &ops.op)
}

#[cfg(feature = "vtpm")]
fn attest_single_vtpm(
    params: &mut RequestParams,
    ops: &AttestSingleServiceOp,
) -> Result<(), SvsmReqError> {
    attest_single_service(vtpm_get_manifest()?.as_slice(), params, ops)
}

fn attest_multiple_services(params: &mut RequestParams) -> Result<(), SvsmReqError> {
    let gpa = PhysAddr::from(params.rcx);

    let attest_op = AttestServicesOp::try_from_guest(gpa)?;

    // Attest multiple services is expected to return a GUID table (mixed endian ordering) of the
    // enumerated active services' attestation manifest. A service that does not have its own
    // manifest is still enumerated, but with an empty data blob.
    #[allow(unused_mut)]
    let mut services = GuidTable::new();

    #[cfg(feature = "vtpm")]
    services.push(SVSM_ATTEST_VTPM_GUID, vtpm_get_manifest()?);

    #[cfg(feature = "uefivars")]
    services.push(SVSM_ATTEST_UEFI_MM_GUID, uefi_mm_get_manifest()?);

    let manifest = services.to_vec()?;
    let nonce = attest_op.get_nonce()?;

    // Hash nonce and manifest per page 29 of
    // "Secure VM Service Module for SEV-SNP Guests 58019 Rev. 1.00".
    let hash = sha512_digest(
        BuffersSliceIoSlicesIter::new(&[nonce.as_slice(), manifest.as_slice()])
            .map_infallible_err(),
    )
    .map_err(hash_error)?;

    // Get attestation report from PSP with Sha512(nonce||manifest) as REPORT_DATA.
    get_attestation_report(hash.as_slice(), manifest.as_slice(), params, &attest_op)
}

#[allow(clippy::needless_pass_by_ref_mut)]
fn attest_single_service_handler(params: &mut RequestParams) -> Result<(), SvsmReqError> {
    // Get the gpa of Attest Single Service Operation structure
    let gpa = PhysAddr::from(params.rcx);

    let attest_op = AttestSingleServiceOp::try_from_guest(gpa)?;

    // Extract the GUID from the Attest Single Service Operation structure.
    // The GUID is used to determine the specific service to be attested.
    match attest_op.get_guid() {
        #[cfg(feature = "vtpm")]
        SVSM_ATTEST_VTPM_GUID => attest_single_vtpm(params, &attest_op),
        #[cfg(feature = "uefivars")]
        SVSM_ATTEST_UEFI_MM_GUID => {
            attest_single_service(uefi_mm_get_manifest()?.as_slice(), params, &attest_op)
        }
        _ => Err(SvsmReqError::unsupported_protocol()),
    }
}

pub fn attest_protocol_request(
    request: u32,
    params: &mut RequestParams,
) -> Result<(), SvsmReqError> {
    match request {
        SVSM_ATTEST_SERVICES => attest_multiple_services(params),
        SVSM_ATTEST_SINGLE_SERVICE => attest_single_service_handler(params),
        _ => Err(SvsmReqError::unsupported_protocol()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::errors::SvsmResultCode;
    use core::mem::offset_of;
    use zerocopy::FromZeros;

    fn is_invalid_parameter(err: &SvsmReqError) -> bool {
        matches!(
            err,
            SvsmReqError::RequestError(SvsmResultCode::INVALID_PARAMETER)
        )
    }

    mod attest_services {
        use super::*;

        fn base_op() -> AttestServicesOp {
            AttestServicesOp::new_zeroed()
        }

        /// Parsing must reject requests with non-zero reserved fields
        /// to enforce forward-compatibility with future spec revisions.
        #[test]
        fn check_valid_rejects_nonzero_reserved() {
            for offset in [
                offset_of!(AttestServicesOp, reserved_1),
                offset_of!(AttestServicesOp, reserved_2),
                offset_of!(AttestServicesOp, reserved_3),
                offset_of!(AttestServicesOp, reserved_4),
            ] {
                let mut bytes = base_op().as_bytes().to_vec();
                bytes[offset] = 1;
                let op = AttestServicesOp::ref_from_bytes(&bytes).unwrap();
                let err = op.check_valid().unwrap_err();
                assert!(
                    is_invalid_parameter(&err),
                    "should reject nonzero reserved at offset {offset:#x}"
                );
            }
        }

        /// The certificate region is optional (size == 0 means absent).
        /// When present, it must enforce MAX_CERTIFICATE_SIZE as an upper
        /// bound to prevent guests from requesting unbounded allocations.
        #[test]
        fn certificate_region_boundary() {
            let mut op = base_op();
            assert!(op.get_certificate_region().unwrap().is_none());

            // 0x4000 is an arbitrary page-aligned GPA; any page-aligned
            // value would work here.
            op.certificate_gpa = 0x4000;
            op.certificate_size = MAX_CERTIFICATE_SIZE as u32;
            assert!(op.get_certificate_region().unwrap().is_some());

            op.certificate_size = (MAX_CERTIFICATE_SIZE + 1) as u32;
            let err = op.get_certificate_region().unwrap_err();
            assert!(is_invalid_parameter(&err));
        }

        /// The certificate GPA must be page-aligned when a certificate
        /// region is requested.
        #[test]
        fn certificate_region_rejects_unaligned_gpa() {
            let mut op = base_op();
            op.certificate_gpa = 0x4001; // not page-aligned
            op.certificate_size = MAX_CERTIFICATE_SIZE as u32;
            let err = op.get_certificate_region().unwrap_err();
            assert!(is_invalid_parameter(&err));
        }
    }

    mod attest_single_service {
        use super::*;

        fn base_op() -> AttestSingleServiceOp {
            AttestSingleServiceOp::new_zeroed()
        }

        /// Only manifest version 0 is currently defined by the protocol.
        /// Parsing must reject any other version to prevent silent
        /// misinterpretation of the manifest payload.
        #[test]
        fn check_valid_rejects_invalid_manifest_version() {
            let mut bytes = base_op().as_bytes().to_vec();
            bytes[offset_of!(AttestSingleServiceOp, manifest_ver)] = 1;
            let op = AttestSingleServiceOp::ref_from_bytes(&bytes).unwrap();
            let err = op.check_valid().unwrap_err();
            assert!(is_invalid_parameter(&err));
        }

        /// check_valid() must reject a non-zero reserved_5. The reserved fields
        /// of the embedded AttestServicesOp are already covered by the
        /// attest_services::check_valid_rejects_nonzero_reserved test.
        #[test]
        fn check_valid_rejects_nonzero_reserved() {
            let mut bytes = base_op().as_bytes().to_vec();
            bytes[offset_of!(AttestSingleServiceOp, reserved_5)] = 1;
            let op = AttestSingleServiceOp::ref_from_bytes(&bytes).unwrap();
            let err = op.check_valid().unwrap_err();
            assert!(is_invalid_parameter(&err));
        }
    }
}
