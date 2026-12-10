// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! The FS segment of user mode, which a Linux program uses for its
//! thread-local storage.

use super::msr::{MSR_FS_BASE, read_msr, write_msr};
use crate::address::{Address, VirtAddr};
use crate::mm::USER_MEM_END;
use core::arch::asm;

/// The FS selector and base of a task, which user mode can change by setting
/// the base or by loading a selector into FS, which also loads the base.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsState {
    selector: u16,
    base: u64,
}

impl FsState {
    /// Returns the state for a base set through the kernel, like Linux does
    /// for `arch_prctl(ARCH_SET_FS)`: the null selector and the base.
    ///
    /// # Returns
    ///
    /// [`None`] if `base` is not a user address.
    pub fn with_base(base: VirtAddr) -> Option<Self> {
        (base < USER_MEM_END).then(|| Self {
            selector: 0,
            base: base.bits() as u64,
        })
    }

    /// Returns the FS selector.
    pub fn selector(&self) -> u16 {
        self.selector
    }

    /// Returns the FS base.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Reads the FS state of the current CPU.
    pub fn read() -> Self {
        let selector: u16;
        // SAFETY: reading the FS selector has no side effects.
        unsafe {
            asm!("mov {0:x}, fs", out(reg) selector, options(nomem, nostack, preserves_flags))
        };
        Self {
            selector,
            base: read_msr(MSR_FS_BASE),
        }
    }

    /// Loads the state into the current CPU. Loading the selector also loads
    /// the base from its descriptor, so the base is written after it.
    ///
    /// # Safety
    ///
    /// The selector must be 0 or one that was read from FS with
    /// [`FsState::read()`], so that loading it does not fault, and the base
    /// must be canonical. Both hold for a state made by
    /// [`FsState::with_base()`] or read from the CPU.
    pub unsafe fn load(&self) {
        // SAFETY: the caller guarantees that the selector can be loaded and
        // that the base is canonical. The kernel does not use FS, so changing
        // it does not affect memory safety.
        unsafe {
            asm!("mov fs, {0:x}", in(reg) self.selector, options(nostack, preserves_flags));
            write_msr(MSR_FS_BASE, self.base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_with_base() {
        let state = FsState::with_base(VirtAddr::new(0x1000)).unwrap();
        assert_eq!(state.selector(), 0);
        assert_eq!(state.base(), 0x1000);
        assert!(FsState::with_base(USER_MEM_END).is_none());
    }
}
