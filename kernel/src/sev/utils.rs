// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use crate::address::{Address, VirtAddr};
use crate::error::SvsmError;
use crate::mm::virt_to_frame;
use crate::types::{GUEST_VMPL, PAGE_SIZE_2M, PageSize};
use crate::utils::MemoryRegion;
use core::arch::asm;
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(non_camel_case_types)]
pub enum SevSnpError {
    FAIL_INPUT(u64),
    FAIL_PERMISSION(u64),
    FAIL_SIZEMISMATCH(u64),
    // Not a real error value, but we want to keep track of this,
    // especially for protocol-specific messaging
    FAIL_UNCHANGED(u64),
}

impl From<SevSnpError> for SvsmError {
    fn from(e: SevSnpError) -> Self {
        Self::SevSnp(e)
    }
}

impl SevSnpError {
    // This should get optimized away by the compiler to a single instruction
    pub fn ret(&self) -> u64 {
        match self {
            Self::FAIL_INPUT(ret)
            | Self::FAIL_UNCHANGED(ret)
            | Self::FAIL_PERMISSION(ret)
            | Self::FAIL_SIZEMISMATCH(ret) => *ret,
        }
    }

    fn with_addr(self, addr: VirtAddr) -> Self {
        let vaddr = addr.bits() as u64;
        match self {
            Self::FAIL_INPUT(_) => Self::FAIL_INPUT(vaddr),
            Self::FAIL_PERMISSION(_) => Self::FAIL_PERMISSION(vaddr),
            Self::FAIL_SIZEMISMATCH(_) => Self::FAIL_SIZEMISMATCH(vaddr),
            Self::FAIL_UNCHANGED(_) => Self::FAIL_UNCHANGED(vaddr),
        }
    }
}

impl fmt::Display for SevSnpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FAIL_INPUT(_) => write!(f, "FAIL_INPUT"),
            Self::FAIL_UNCHANGED(_) => write!(f, "FAIL_UNCHANGED"),
            Self::FAIL_PERMISSION(_) => write!(f, "FAIL_PERMISSION"),
            Self::FAIL_SIZEMISMATCH(_) => write!(f, "FAIL_SIZEMISMATCH"),
        }
    }
}

/// Validates or rescinds validation of the page of the given size at `vaddr`.
///
/// # Safety
///
/// See `pvalidate_range()`
unsafe fn pvalidate_page(
    vaddr: VirtAddr,
    size: PageSize,
    valid: PvalidateOp,
) -> Result<(), SvsmError> {
    // Validation as a 2 MB page can only be attempted if the underlying
    // mapping is a 2 MB mapping.
    let ret = if size == PageSize::Regular || virt_to_frame(vaddr).size() >= PAGE_SIZE_2M {
        // SAFETY: the caller promises that the validation operation is safe.
        unsafe { pvalidate(vaddr, size, valid) }
    } else {
        Err(SevSnpError::FAIL_SIZEMISMATCH(6).into())
    };
    match ret {
        Ok(()) => Ok(()),
        // If we fail, try to fall back to regular-sized pages.
        Err(SvsmError::SevSnp(SevSnpError::FAIL_SIZEMISMATCH(_))) if size == PageSize::Huge => {
            MemoryRegion::new(vaddr, PAGE_SIZE_2M)
                .iter_pages(PageSize::Regular)
                // SAFETY: the caller promises that the validation operation is safe.
                .try_for_each(|addr| unsafe { pvalidate_page(addr, PageSize::Regular, valid) })
        }
        Err(SvsmError::SevSnp(e)) => Err(e.with_addr(vaddr).into()),
        Err(e) => Err(e),
    }
}

/// # Safety
/// The caller is required to ensure that conversion of the virtual address
/// range does not violate memory safety.
pub unsafe fn pvalidate_range(
    region: MemoryRegion<VirtAddr>,
    valid: PvalidateOp,
) -> Result<(), SvsmError> {
    for (addr, size) in region.iter_pages_largest() {
        // SAFETY: the caller promises that the validation operation is safe.
        unsafe { pvalidate_page(addr, size, valid)? };
    }

    Ok(())
}

/// The desired state of the page passed to PVALIDATE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum PvalidateOp {
    Invalid = 0,
    Valid = 1,
}

/// # Safety
/// The caller is required to ensure that conversion of the virtual address
/// does not violate memory safety.
pub unsafe fn pvalidate(
    vaddr: VirtAddr,
    size: PageSize,
    valid: PvalidateOp,
) -> Result<(), SvsmError> {
    let rax = vaddr.bits();
    let rcx: u64 = match size {
        PageSize::Regular => 0,
        PageSize::Huge => 1,
    };
    let rdx = valid as u64;
    let ret: u64;
    let cf: u64;

    // SAFETY: the caller promises that the validation operation is safe.
    unsafe {
        asm!("xorq %r8, %r8",
             "pvalidate",
             "adcq %r8, %r8",
             in("rax")  rax,
             in("rcx")  rcx,
             in("rdx")  rdx,
             lateout("rax") ret,
             lateout("r8") cf,
             options(att_syntax));
    }

    let changed = cf == 0;

    match ret {
        0 if changed => Ok(()),
        0 if !changed => Err(SevSnpError::FAIL_UNCHANGED(0x10).into()),
        1 => Err(SevSnpError::FAIL_INPUT(ret).into()),
        6 => Err(SevSnpError::FAIL_SIZEMISMATCH(ret).into()),
        _ => {
            log::error!("PVALIDATE: unexpected return value: {ret}");
            unreachable!();
        }
    }
}

/// Executes the vmmcall instruction.
/// # Safety
/// The VMMCALL handler (either in the hypervisor or as emulated by an
/// exception handler) may treat the register contents as pointers to data
/// structures that may be modified during by the call that is being invoked.
/// The caller is obligated to ensure that any registers supplied as part of
/// the raw call have contents that are consistent with the expectations of
/// memory safety.
pub unsafe fn raw_vmmcall(eax: u32, ebx: u32, ecx: u32, edx: u32) -> i32 {
    let new_eax;
    // SAFETY: the caller promises that the VMMCALL operation is safe.
    unsafe {
        asm!(
            // bx register is reserved by llvm so it can't be passed in
            // directly and must be restored
            "xchg %rbx, {0:r}",
            "vmmcall",
            "xchg %rbx, {0:r}",
            in(reg) ebx as u64,
            inout("eax") eax => new_eax,
            in("ecx") ecx,
            in("edx") edx,
            options(att_syntax));
    }
    new_eax
}

/// Sets the dr7 register to the given value
pub fn set_dr7(new_val: u64) {
    // SAFETY: writing DR7 does not affect memory safety.
    unsafe {
        asm!("mov {0}, %dr7", in(reg) new_val, options(att_syntax));
    }
}

pub fn get_dr7() -> u64 {
    let out;
    // SAFETY: reading DR7 does not affect memory safety.
    unsafe { asm!("mov %dr7, {0}", out(reg) out, options(att_syntax)) };
    out
}

/// VMGEXIT operations generally need to be performed with interrupts disabled
/// to ensure that an interrupt cannot cause the GHCB MSR to change prior to
/// exiting to the host.  It is the caller's responsibility to ensure that
/// interrupt handling is configured correctly for the attemtped operation.
///
/// VMGEXIT does not modify any register state, and the only memory that can be
/// changed during VMGEXIT is memory that is already visible to the host and
/// is subject to change even outside of the scope of VMGEXIT.  Therefore,
/// use of VMGEXIT cannot cause unsafe behavior.
pub fn raw_vmgexit() {
    // SAFETY: executing VMMCALL does not affect memory safety.
    unsafe {
        asm!("rep; vmmcall", options(att_syntax));
    }
}

bitflags::bitflags! {
    pub struct RMPFlags: u64 {
        const VMPL0 = 0;
        const VMPL1 = 1;
        const VMPL2 = 2;
        const VMPL3 = 3;
        const GUEST_VMPL = GUEST_VMPL as u64;
        const READ = 1u64 << 8;
        const WRITE = 1u64 << 9;
        const X_USER = 1u64 << 10;
        const X_SUPER = 1u64 << 11;
        const BIT_VMSA = 1u64 << 16;
        const NONE = 0;
        const RWX = Self::READ.bits() | Self::WRITE.bits() | Self::X_USER.bits() | Self::X_SUPER.bits();
        const VMSA = Self::READ.bits() | Self::BIT_VMSA.bits();
    }
}

/// # Safety
/// The caller is required to ensure that conversion of the virtual address
/// does not violate memory safety.  Memory safety could be affected if the
/// page is exposed to a lower VMPL or becomes a VMSA.
pub unsafe fn rmp_adjust(addr: VirtAddr, flags: RMPFlags, size: PageSize) -> Result<(), SvsmError> {
    let rcx: u64 = match size {
        PageSize::Regular => 0,
        PageSize::Huge => 1,
    };
    let rax: u64 = addr.bits() as u64;
    let rdx: u64 = flags.bits();
    let mut ret: u64;
    let mut ex: u64;

    // SAFETY: the caller promises that the adjust operation is safe.
    unsafe {
        asm!("1: rmpadjust
                 xorq %rcx, %rcx
              2:
              .pushsection \"__exception_table\",\"a\"
              .balign 16
              .quad (1b)
              .quad (2b)
              .popsection",
                inout("rax") rax => ret,
                inout("rcx") rcx => ex,
                in("rdx") rdx,
                options(att_syntax));
    }

    if ex != 0 {
        // Report exceptions just as FAIL_INPUT
        return Err(SevSnpError::FAIL_INPUT(1).into());
    }

    match ret {
        0 => Ok(()),
        1 => Err(SevSnpError::FAIL_INPUT(ret).into()),
        2 => Err(SevSnpError::FAIL_PERMISSION(ret).into()),
        6 => Err(SevSnpError::FAIL_SIZEMISMATCH(ret).into()),
        _ => {
            log::error!("RMPADJUST: Unexpected return value: {ret:#x}");
            unreachable!();
        }
    }
}

pub fn rmp_revoke_guest_access(vaddr: VirtAddr, size: PageSize) -> Result<(), SvsmError> {
    (RMPFlags::GUEST_VMPL.bits()..=RMPFlags::VMPL3.bits())
        .map(RMPFlags::from_bits_truncate)
        // SAFETY: revoking guest access can never affect memory safety.
        .try_for_each(|vmpl| unsafe { rmp_adjust(vaddr, vmpl | RMPFlags::NONE, size) })
}

/// # Safety
/// The caller is required to ensure that exposing this address to the guest
/// will not affect memory safety.
pub unsafe fn rmp_grant_guest_access(vaddr: VirtAddr, size: PageSize) -> Result<(), SvsmError> {
    // SAFETY: the caller promises that this operation is safe.
    unsafe { rmp_adjust(vaddr, RMPFlags::GUEST_VMPL | RMPFlags::RWX, size) }
}

/// Grants the guest VMPL access to the page of the given `size` at `vaddr`,
/// using huge pages if possible.
///
/// # Safety
///
/// The caller is required to ensure that exposing this address to the guest
/// will not affect memory safety.
pub unsafe fn rmp_grant_guest_access_page(
    vaddr: VirtAddr,
    size: PageSize,
) -> Result<(), SvsmError> {
    // SAFETY: the caller promises that this operation is safe.
    match unsafe { rmp_grant_guest_access(vaddr, size) } {
        Err(SvsmError::SevSnp(SevSnpError::FAIL_SIZEMISMATCH(_))) if size == PageSize::Huge => {
            MemoryRegion::new(vaddr, PAGE_SIZE_2M)
                .iter_pages(PageSize::Regular)
                // SAFETY: the caller promises that this operation is safe.
                .try_for_each(|addr| unsafe { rmp_grant_guest_access(addr, PageSize::Regular) })
        }
        result => result,
    }
}

/// # Safety
/// The caller is required to ensure that this operation is only attempted on
/// a page that can safely be used as a guest VMSA.
pub unsafe fn rmp_set_guest_vmsa(vaddr: VirtAddr) -> Result<(), SvsmError> {
    rmp_revoke_guest_access(vaddr, PageSize::Regular)?;
    // SAFETY: the caller has already confirmed that this page can be used
    // as a guest VMSA< which implies that the memory no longer has safety
    // properties.
    unsafe {
        rmp_adjust(
            vaddr,
            RMPFlags::GUEST_VMPL | RMPFlags::VMSA,
            PageSize::Regular,
        )
    }
}

/// # Safety
/// The caller is required to ensure that this operation is only attempted on
/// a page that is already exposed to the guest.
pub unsafe fn rmp_clear_guest_vmsa(vaddr: VirtAddr) -> Result<(), SvsmError> {
    rmp_revoke_guest_access(vaddr, PageSize::Regular)?;
    // SAFETY: the caller promises that this operation is safe.
    unsafe { rmp_grant_guest_access(vaddr, PageSize::Regular) }
}
