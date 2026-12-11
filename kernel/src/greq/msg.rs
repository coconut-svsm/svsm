// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (C) 2023 IBM
//
// Author: Claudio Carvalho <cclaudio@linux.ibm.com>

//! Message that carries an encrypted `SNP_GUEST_REQUEST` command in the payload

use core::mem::{offset_of, size_of};

use cocoon_tpm_crypto::{
    CryptoError,
    aead::{AeadAlg, AeadInstance},
};
use cocoon_tpm_utils_common::io_slices::{
    IoSlicesIterCommon as _, SingletonIoSlice, SingletonIoSliceMut,
};

use crate::error::SvsmError;
use crate::{sev::secrets_page::VMPCK_SIZE, types::PAGE_SIZE};

use zerocopy::{FromBytes, Immutable, IntoBytes};

/// Version of the message header
const HDR_VERSION: u8 = 1;
/// Version of the message payload
const MSG_VERSION: u8 = 1;

// AEAD parameters of the message format (AMD SEV-SNP spec. table 98)

/// Initialization vector size (96 bits)
const IV_SIZE: usize = 12;
/// Authenticated tag size (128 bits)
const AUTHTAG_SIZE: usize = 16;

/// AEAD Algorithm Encodings (AMD SEV-SNP spec. table 99)
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum SnpGuestRequestAead {
    Invalid = 0,
    Aes256Gcm = 1,
}

/// Message Type Encodings (AMD SEV-SNP spec. table 100)
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum SnpGuestRequestMsgType {
    Invalid = 0,
    ReportRequest = 5,
    ReportResponse = 6,
}

impl TryFrom<u8> for SnpGuestRequestMsgType {
    type Error = SvsmError;

    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            x if x == Self::Invalid as u8 => Ok(Self::Invalid),
            x if x == Self::ReportRequest as u8 => Ok(Self::ReportRequest),
            x if x == Self::ReportResponse as u8 => Ok(Self::ReportResponse),
            _ => Err(SvsmError::InvalidParameter),
        }
    }
}

/// Message header size
const MSG_HDR_SIZE: usize = size_of::<SnpGuestRequestMsgHdr>();
/// Message payload size
const MSG_PAYLOAD_SIZE: usize = PAGE_SIZE - MSG_HDR_SIZE;

/// Maximum buffer size that the hypervisor takes to store the
/// SEV-SNP certificates
pub const SNP_GUEST_REQ_MAX_DATA_SIZE: usize = 4 * PAGE_SIZE;

/// `SNP_GUEST_REQUEST` message header format (AMD SEV-SNP spec. table 98)
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable)]
pub struct SnpGuestRequestMsgHdr {
    /// Message authentication tag
    authtag: [u8; 32],
    /// The sequence number for this message
    msg_seqno: u64,
    /// Reserve. Must be zero.
    rsvd1: [u8; 8],
    /// The AEAD used to encrypt this message
    algo: u8,
    /// The version of the message header
    hdr_version: u8,
    /// The size of the message header in bytes
    hdr_sz: u16,
    /// The type of the payload
    msg_type: u8,
    /// The version of the payload
    msg_version: u8,
    /// The size of the payload in bytes
    msg_sz: u16,
    /// Reserved. Must be zero.
    rsvd2: u32,
    /// The ID of the VMPCK used to protect this message
    msg_vmpck: u8,
    /// Reserved. Must be zero.
    rsvd3: [u8; 35],
}

const _: () = assert!(size_of::<SnpGuestRequestMsgHdr>() <= u16::MAX as usize);

impl SnpGuestRequestMsgHdr {
    /// Allocate a new [`SnpGuestRequestMsgHdr`] and initialize it
    pub fn new(msg_sz: u16, msg_type: SnpGuestRequestMsgType, msg_seqno: u64) -> Self {
        Self {
            msg_seqno,
            algo: SnpGuestRequestAead::Aes256Gcm as u8,
            hdr_version: HDR_VERSION,
            hdr_sz: MSG_HDR_SIZE as u16,
            msg_type: msg_type as u8,
            msg_version: MSG_VERSION,
            msg_sz,
            msg_vmpck: 0,
            ..Default::default()
        }
    }

    /// Set the authenticated tag
    fn set_authtag(&mut self, new_tag: &[u8]) -> Result<(), SvsmError> {
        self.authtag
            .get_mut(..new_tag.len())
            .ok_or(SvsmError::InvalidParameter)?
            .copy_from_slice(new_tag);
        Ok(())
    }

    /// Validate the [`SnpGuestRequestMsgHdr`] fields
    fn validate(&self, msg_type: SnpGuestRequestMsgType, msg_seqno: u64) -> Result<(), SvsmError> {
        if self.hdr_version != HDR_VERSION
            || self.hdr_sz != MSG_HDR_SIZE as u16
            || self.algo != SnpGuestRequestAead::Aes256Gcm as u8
            || self.msg_type != msg_type as u8
            || self.msg_vmpck != 0
            || self.msg_seqno != msg_seqno
        {
            return Err(SvsmError::InvalidFormat);
        }
        Ok(())
    }

    /// Get a slice of the header fields used as additional authenticated data (AAD)
    fn get_aad_slice(&self) -> &[u8] {
        let algo_offset = offset_of!(Self, algo);
        &self.as_bytes()[algo_offset..]
    }
}

impl Default for SnpGuestRequestMsgHdr {
    /// default() method implementation. We can't derive Default because
    /// the field "rsvd3: [u8; 35]" conflicts with the Default trait, which
    /// supports up to [T; 32].
    fn default() -> Self {
        Self {
            authtag: [0; 32],
            msg_seqno: 0,
            rsvd1: [0; 8],
            algo: 0,
            hdr_version: 0,
            hdr_sz: 0,
            msg_type: 0,
            msg_version: 0,
            msg_sz: 0,
            rsvd2: 0,
            msg_vmpck: 0,
            rsvd3: [0; 35],
        }
    }
}

/// `SNP_GUEST_REQUEST` message format
#[repr(C, align(4096))]
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes, Immutable)]
pub struct SnpGuestRequestMsg {
    hdr: SnpGuestRequestMsgHdr,
    pld: [u8; MSG_PAYLOAD_SIZE],
}

// The GHCB spec says it has to fit in one page and be page aligned
const _: () = assert!(size_of::<SnpGuestRequestMsg>() <= PAGE_SIZE);

impl SnpGuestRequestMsg {
    /// Encrypt the provided `SNP_GUEST_REQUEST` command and store the result in the actual message payload
    ///
    /// The command will be encrypted using AES-256 GCM and part of the message header will be
    /// used as additional authenticated data (AAD).
    ///
    /// # Arguments
    ///
    /// * `msg_type`: Type of the command stored in the `command` buffer.
    /// * `msg_seqno`: VMPL0 sequence number to be used in the message. The PSP will reject
    ///   subsequent messages when it detects that the sequence numbers are
    ///   out of sync. The sequence number is also used as initialization
    ///   vector (IV) in encryption.
    /// * `vmpck0`: VMPCK0 key that will be used to encrypt the command.
    /// * `command`: command slice to be encrypted.
    ///
    /// # Returns
    ///
    /// () on success and [`SvsmError`] on error.
    pub fn encrypt_set(
        &mut self,
        msg_type: SnpGuestRequestMsgType,
        msg_seqno: u64,
        vmpck0: &[u8; VMPCK_SIZE],
        command: &[u8],
    ) -> Result<(), SvsmError> {
        let payload_size_u16 =
            u16::try_from(command.len()).map_err(|_| SvsmError::InvalidParameter)?;

        let mut msg_hdr = SnpGuestRequestMsgHdr::new(payload_size_u16, msg_type, msg_seqno);
        let aad: &[u8] = msg_hdr.get_aad_slice();
        let iv: [u8; IV_SIZE] = build_iv(msg_seqno);

        // Zero the whole payload: the message page is shared with the
        // hypervisor and must not leak stale data beyond the ciphertext.
        self.pld.fill(0);

        // The command must fit into the message payload.
        let ciphertext = self
            .pld
            .get_mut(..command.len())
            .ok_or(SvsmError::InvalidParameter)?;

        let mut aead = AeadInstance::new(AeadAlg::Aes256Gcm, vmpck0).map_err(aead_error)?;

        // Encrypt the provided command into the message payload. The AEAD
        // interface keeps the authentication tag detached, and the message
        // format stores it in the message header.
        let mut authtag = [0u8; AUTHTAG_SIZE];
        aead.encrypt(
            &iv,
            SingletonIoSlice::new(aad).map_infallible_err(),
            SingletonIoSliceMut::new(ciphertext).map_infallible_err(),
            SingletonIoSlice::new(command).map_infallible_err(),
            &mut authtag,
        )
        .map_err(aead_error)?;

        msg_hdr.set_authtag(&authtag)?;

        self.hdr = msg_hdr;

        Ok(())
    }

    /// Decrypt the `SNP_GUEST_REQUEST` command stored in the message and store the decrypted command in
    /// the provided `outbuf`.
    ///
    /// The command stored in the message payload is usually a response command received from the PSP.
    /// It will be decrypted using AES-256 GCM and part of the message header will be used as
    /// additional authenticated data (AAD).
    ///
    /// # Arguments
    ///
    /// * `msg_type`: Type of the command stored in the message payload
    /// * `msg_seqno`: VMPL0 sequence number that was used in the message.
    /// * `vmpck0`: VMPCK0 key, it will be used to decrypt the message
    /// * `outbuf`: buffer that will be used to store the decrypted message payload
    ///
    /// # Returns
    ///
    /// * Success
    ///     * usize: Number of bytes written to `outbuf`
    /// * Error
    ///     * [`SvsmError`]
    pub fn decrypt_get(
        &mut self,
        msg_type: SnpGuestRequestMsgType,
        msg_seqno: u64,
        vmpck0: &[u8; VMPCK_SIZE],
        outbuf: &mut [u8],
    ) -> Result<usize, SvsmError> {
        self.hdr.validate(msg_type, msg_seqno)?;

        let iv: [u8; IV_SIZE] = build_iv(msg_seqno);
        let aad: &[u8] = self.hdr.get_aad_slice();

        let ciphertext_end = usize::from(self.hdr.msg_sz);

        // The message payload must be large enough to hold the ciphertext.
        let ciphertext = self
            .pld
            .get(..ciphertext_end)
            .ok_or(SvsmError::MessageDecryptionFailure)?;

        // The provided buffer must be large enough to hold the plaintext.
        let plaintext = outbuf
            .get_mut(..ciphertext_end)
            .ok_or(SvsmError::InvalidParameter)?;

        // The authentication tag is detached: take it from the message header.
        let authtag = self
            .hdr
            .authtag
            .get(..AUTHTAG_SIZE)
            .ok_or(SvsmError::MessageDecryptionFailure)?;

        let mut aead = AeadInstance::new(AeadAlg::Aes256Gcm, vmpck0).map_err(aead_error)?;

        aead.decrypt(
            &iv,
            SingletonIoSlice::new(aad).map_infallible_err(),
            SingletonIoSliceMut::new(plaintext).map_infallible_err(),
            SingletonIoSlice::new(ciphertext).map_infallible_err(),
            authtag,
        )
        .map_err(aead_error)?;

        Ok(ciphertext_end)
    }
}

/// Map an AEAD [`CryptoError`] to a [`SvsmError`].
///
/// The distinction is relevant to the caller in
/// [`super::driver`]: on `SvsmError::InvalidParameter`
/// it reports the error without invalidating the VMPCK0 key, while any other
/// error causes the VMPCK0 to get cleared. Buffer size problems must
/// therefore map to `InvalidParameter`, while an authentication failure maps
/// to `MessageDecryptionFailure`.
fn aead_error(err: CryptoError) -> SvsmError {
    match err {
        CryptoError::SignatureVerificationFailure => SvsmError::MessageDecryptionFailure,
        CryptoError::KeySize
        | CryptoError::InvalidIV
        | CryptoError::InvalidParams
        | CryptoError::InvalidMessageLength
        | CryptoError::RequestTooBig => SvsmError::InvalidParameter,
        _ => SvsmError::InvalidFormat,
    }
}

/// Build the initialization vector for AES-256 GCM
fn build_iv(msg_seqno: u64) -> [u8; IV_SIZE] {
    const U64_SIZE: usize = size_of::<u64>();
    let mut iv = [0u8; IV_SIZE];

    iv[..U64_SIZE].copy_from_slice(&msg_seqno.to_ne_bytes());
    iv
}

/// Data page(s) the hypervisor will use to store certificate data in
/// an extended `SNP_GUEST_REQUEST`
pub type SnpGuestRequestExtData = [u8; SNP_GUEST_REQ_MAX_DATA_SIZE];

const _: () = assert!(
    offset_of!(SnpGuestRequestMsgHdr, authtag) == 0
        && offset_of!(SnpGuestRequestMsgHdr, msg_seqno) == 0x20
        && offset_of!(SnpGuestRequestMsgHdr, rsvd1) == 0x28
        && offset_of!(SnpGuestRequestMsgHdr, algo) == 0x30
        && offset_of!(SnpGuestRequestMsgHdr, hdr_version) == 0x31
        && offset_of!(SnpGuestRequestMsgHdr, hdr_sz) == 0x32
        && offset_of!(SnpGuestRequestMsgHdr, msg_type) == 0x34
        && offset_of!(SnpGuestRequestMsgHdr, msg_version) == 0x35
        && offset_of!(SnpGuestRequestMsgHdr, msg_sz) == 0x36
        && offset_of!(SnpGuestRequestMsgHdr, rsvd2) == 0x38
        && offset_of!(SnpGuestRequestMsgHdr, msg_vmpck) == 0x3c
        && offset_of!(SnpGuestRequestMsgHdr, rsvd3) == 0x3d
);

const _: () = assert!(
    offset_of!(SnpGuestRequestMsg, hdr) == 0 && offset_of!(SnpGuestRequestMsg, pld) == 0x60
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_size() {
        let hdr = SnpGuestRequestMsgHdr::default();
        let aad = hdr.get_aad_slice();

        const HDR_ALGO_OFFSET: usize = 48;

        assert_eq!(aad.len(), MSG_HDR_SIZE - HDR_ALGO_OFFSET);
    }

    #[test]
    fn encrypt_decrypt_payload() {
        let mut msg = SnpGuestRequestMsg {
            hdr: SnpGuestRequestMsgHdr::default(),
            pld: [0; MSG_PAYLOAD_SIZE],
        };

        const PLAINTEXT: &[u8] = b"request-to-be-encrypted";
        let vmpck0 = [5u8; VMPCK_SIZE];
        let vmpck0_seqno: u64 = 1;

        msg.encrypt_set(
            SnpGuestRequestMsgType::ReportRequest,
            vmpck0_seqno,
            &vmpck0,
            PLAINTEXT,
        )
        .unwrap();

        let mut outbuf = [0u8; PLAINTEXT.len()];

        let outbuf_len = msg
            .decrypt_get(
                SnpGuestRequestMsgType::ReportRequest,
                vmpck0_seqno,
                &vmpck0,
                &mut outbuf,
            )
            .unwrap();

        assert_eq!(outbuf_len, PLAINTEXT.len());

        assert_eq!(outbuf, PLAINTEXT);
    }
}
