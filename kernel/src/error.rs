// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2023 SUSE LLC
//
// Author: Carlos López <carlos.lopez@suse.com>

//! High level error typing for the public SVSM APIs.
//!
//! This module contains the generic [`SvsmError`] type, which may be returned
//! from any public API in this codebase to signal an error during SVSM
//! operation. Each variant of the type may give more specific information
//! about the source of the error.
//!
//! As a general rule, functions private to a given module may directly return
//! leaf error types, which are contained in [`SvsmError`] variants. Public
//! functions should return an [`SvsmError`] containing a leaf error type,
//! usually the one corresponding to that module. Each module should provide
//! a way to convert a leaf error into a SvsmError via the [`From`] trait.

#[cfg(feature = "attest")]
use crate::attest::AttestationError;
#[cfg(feature = "block")]
use crate::block::BlockDeviceError;
use crate::cpu::vc::VcError;
use crate::fs::FsError;
use crate::insn_decode::InsnError;
use crate::mm::alloc::AllocError;
use crate::sev::SevSnpError;
use crate::sev::ghcb::GhcbError;
use crate::sev::msr_protocol::GhcbMsrError;
use crate::syscall::ObjError;
use crate::task::TaskError;
use crate::tdx::TdxError;
use crate::utils::immut_after_init::ImmutAfterInitError;
#[cfg(feature = "virtio-drivers")]
use crate::virtio::VirtioError;
#[cfg(feature = "vsock")]
use crate::vsock::VsockError;
use elf::ElfError;
use syscall::SysCallError;

/// Errors related to I/O operations.
#[derive(Clone, Copy, Debug)]
pub enum IoError {
    /// Unexpected end of file.
    UnexpectedEof,
}

/// Errors related to APIC handling.  These may originate from multiple
/// layers in the system.
#[derive(Clone, Copy, Debug)]
pub enum ApicError {
    /// An error arising because APIC emulation is disabled.
    Disabled,

    /// An error related to APIC emulation.
    Emulation,

    /// An access was attempted on an invalid or unsupported register.
    InvalidRegister,

    /// An error related to APIC registration.
    Registration,
}

/// A generic error during SVSM operation.
#[derive(Clone, Copy, Debug)]
pub enum SvsmError {
    /// Errors related to platform initialization.
    PlatformInit,
    /// Errors during ELF parsing and loading.
    Elf(ElfError),
    /// Errors related to GHCB
    Ghcb(GhcbError),
    /// Errors related to MSR protocol
    GhcbMsr(GhcbMsrError),
    /// Errors related to SEV-SNP operations, like PVALIDATE or RMPUPDATE
    SevSnp(SevSnpError),
    /// Errors related to TDX operations
    Tdx(TdxError),
    /// Generic errors related to memory management
    Mem,
    /// Errors related to the memory allocator
    Alloc(AllocError),
    /// Error reported when there is no VMSA set up.
    MissingVMSA,
    /// Error reported when there is no CAA (Calling Area Address) set up.
    MissingCAA,
    /// Error reported when there is no secrets page set up.
    MissingSecrets,
    /// Instruction decode related errors
    Insn(InsnError),
    /// Invalid address, usually provided by the guest
    InvalidAddress,
    /// Error reported when convert a usize to Bytes
    InvalidBytes,
    /// Error reported when converting to UTF-8
    InvalidUtf8,
    /// A path passed by user mode is longer than `PATH_MAX`
    PathTooLong,
    /// A fault occurred
    Fault,
    /// Errors related to firmware parsing
    Firmware,
    /// Errors related to console operation
    Console,
    /// Errors related to IGVM parameter parsing.
    Igvm,
    /// Errors related to ACPI parsing.
    Acpi,
    /// Errors from the filesystem.
    FileSystem(FsError),
    /// Obj related error
    Obj(ObjError),
    /// Task management errors,
    Task(TaskError),
    /// Errors from #VC handler
    Vc(VcError),
    /// The operation is not supported.
    NotSupported,
    /// An invalid parameter was specified.
    InvalidParameter,
    /// A data object with an invalid format was specified.
    InvalidFormat,
    /// An encrypted message could not be decrypted.
    MessageDecryptionFailure,
    /// Errors raised following an SNP guest request.
    SnpGuestRequest(u32),
    /// Generic errors related to APIC emulation.
    Apic(ApicError),
    /// Errors related to Hyper-V.
    HyperV(u16),
    /// Errors related to Virtio drivers.
    #[cfg(feature = "virtio-drivers")]
    Virtio(VirtioError),
    /// Errors related to block devices.
    #[cfg(feature = "block")]
    Block(BlockDeviceError),
    /// Errors related to attesting SVSM's launch evidence.
    #[cfg(feature = "attest")]
    TeeAttestation(AttestationError),
    /// Errors related to ImmutAfterInitCell
    ImmutAfterInit(ImmutAfterInitError),
    /// Errors related to vsock.
    #[cfg(feature = "vsock")]
    Vsock(VsockError),
    /// Errors related to I/O operations.
    Io(IoError),
    /// Errors related to LogBuffer
    LogError,
}

impl From<IoError> for SvsmError {
    fn from(err: IoError) -> Self {
        Self::Io(err)
    }
}

impl From<ElfError> for SvsmError {
    fn from(err: ElfError) -> Self {
        Self::Elf(err)
    }
}

impl From<ApicError> for SvsmError {
    fn from(err: ApicError) -> Self {
        Self::Apic(err)
    }
}

impl From<ObjError> for SvsmError {
    fn from(err: ObjError) -> Self {
        Self::Obj(err)
    }
}

#[cfg(feature = "virtio-drivers")]
impl From<VirtioError> for SvsmError {
    fn from(err: VirtioError) -> Self {
        Self::Virtio(err)
    }
}

#[cfg(feature = "block")]
impl From<BlockDeviceError> for SvsmError {
    fn from(err: BlockDeviceError) -> Self {
        Self::Block(err)
    }
}

#[cfg(feature = "vsock")]
impl From<VsockError> for SvsmError {
    fn from(err: VsockError) -> Self {
        Self::Vsock(err)
    }
}

impl From<SvsmError> for SysCallError {
    fn from(err: SvsmError) -> Self {
        match err {
            SvsmError::Alloc(AllocError::OutOfMemory) | SvsmError::Mem => SysCallError::ENOMEM,

            SvsmError::FileSystem(fs_err) => match fs_err {
                FsError::Inval => SysCallError::EINVAL,
                FsError::FileExists => SysCallError::EEXIST,
                FsError::FileNotFound => SysCallError::ENOENT,
                FsError::NotSupported => SysCallError::EOPNOTSUPP,
                FsError::NameTooLong => SysCallError::ENAMETOOLONG,
                FsError::FileTooBig => SysCallError::EFBIG,
                // Linux reports access through a file descriptor that was
                // not opened for it as a bad file descriptor.
                FsError::BadHandle | FsError::ReadOnly | FsError::WriteOnly => SysCallError::EBADF,
                FsError::Busy => SysCallError::EBUSY,
                FsError::NotEmpty => SysCallError::ENOTEMPTY,
                FsError::IsFile => SysCallError::ENOTDIR,
                FsError::IsDir => SysCallError::EISDIR,
                FsError::OutOfRange => SysCallError::ENXIO,
                FsError::TextBusy => SysCallError::ETXTBSY,
                FsError::PackIt(_) => SysCallError::EIO,
            },

            SvsmError::Obj(ObjError::InvalidHandle | ObjError::NotFound) => SysCallError::EBADF,
            SvsmError::Obj(ObjError::Busy) => SysCallError::EBUSY,

            SvsmError::NotSupported => SysCallError::EOPNOTSUPP,

            SvsmError::InvalidAddress | SvsmError::Fault => SysCallError::EFAULT,

            SvsmError::PathTooLong => SysCallError::ENAMETOOLONG,

            SvsmError::Task(TaskError::ArgListTooLong) => SysCallError::E2BIG,

            // The file is not an executable ELF binary.
            SvsmError::Elf(_) => SysCallError::ENOEXEC,

            SvsmError::InvalidBytes | SvsmError::InvalidUtf8 | SvsmError::InvalidParameter => {
                SysCallError::EINVAL
            }

            _ => SysCallError::EIO,
        }
    }
}
