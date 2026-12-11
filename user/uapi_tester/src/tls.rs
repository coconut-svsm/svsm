// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the thread pointer, which Linux programs keep in the FS base,
//! and the thread id.

use super::sys::{sys1, sys3};
use core::arch::asm;
use userlib::{ARCH_GET_FS, ARCH_SET_FS, SysCallError, SysNo};

/// Checks that `set_tid_address()` returns the id of the task, which is not 0
/// and stays the same.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_set_tid_address() {
    let mut tid_word = 0u32;
    let tid = sys1(SysNo::SetTidAddress, &raw mut tid_word as u64).unwrap();
    assert!(tid > 0 && tid < u64::from(u32::MAX));
    assert_eq!(sys1(SysNo::SetTidAddress, 0), Ok(tid));
}

/// Reads the first word at the FS base, like the thread pointer of a Linux
/// program, which points to itself.
fn read_fs_0() -> u64 {
    let value: u64;
    // SAFETY: the caller set the FS base to a valid, readable address.
    unsafe {
        asm!("mov {}, qword ptr fs:[0]", out(reg) value, options(nostack, readonly));
    }
    value
}

/// Checks that `arch_prctl(ARCH_SET_FS)` sets the FS base, that the base
/// stays across system calls, and that bad requests fail like on Linux.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_arch_prctl_set_fs() {
    static TCB: [u64; 2] = [0x1234_5678_9abc_def0, 0];
    let tcb = TCB.as_ptr() as u64;

    assert_eq!(sys3(SysNo::ArchPrctl, ARCH_SET_FS, tcb, 0), Ok(0));
    assert_eq!(read_fs_0(), TCB[0]);

    // The base stays when the task makes more system calls.
    for _ in 0..10 {
        assert_eq!(sys3(SysNo::ArchPrctl, ARCH_SET_FS, tcb, 0), Ok(0));
    }
    assert_eq!(read_fs_0(), TCB[0]);

    // The code is an `int`, so the upper bits are ignored.
    assert_eq!(sys3(SysNo::ArchPrctl, 0xffff_ffff_0000_1002, tcb, 0), Ok(0));

    // An address outside of user memory, or one that is not canonical, is
    // refused and does not change the base. So is a code that is not
    // supported.
    for addr in [
        (1 << 47) - 4096,
        1 << 47,
        0xffff_8000_0000_0000,
        0x0001_0000_0000_0000,
        u64::MAX,
    ] {
        assert_eq!(
            sys3(SysNo::ArchPrctl, ARCH_SET_FS, addr, 0),
            Err(SysCallError::EPERM)
        );
    }
    // ARCH_SET_GS
    assert_eq!(
        sys3(SysNo::ArchPrctl, 0x1001, tcb, 0),
        Err(SysCallError::EINVAL)
    );
    assert_eq!(sys3(SysNo::ArchPrctl, 0, tcb, 0), Err(SysCallError::EINVAL));
    assert_eq!(read_fs_0(), TCB[0]);

    // Leave the base as the task started.
    assert_eq!(sys3(SysNo::ArchPrctl, ARCH_SET_FS, 0, 0), Ok(0));
}

/// Returns the FS base with `arch_prctl(ARCH_GET_FS)`.
fn get_fs_base() -> u64 {
    let mut base = u64::MAX;
    assert_eq!(
        sys3(SysNo::ArchPrctl, ARCH_GET_FS, &raw mut base as u64, 0),
        Ok(0)
    );
    base
}

/// Checks that `arch_prctl(ARCH_GET_FS)` returns the base that
/// `ARCH_SET_FS` set, and fails with EFAULT for a bad pointer.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_arch_prctl_get_fs() {
    assert_eq!(get_fs_base(), 0);

    let tcb = 0x1234_5000;
    assert_eq!(sys3(SysNo::ArchPrctl, ARCH_SET_FS, tcb, 0), Ok(0));
    assert_eq!(get_fs_base(), tcb);

    for addr in [0, 0x0001_0000_0000_0000] {
        assert_eq!(
            sys3(SysNo::ArchPrctl, ARCH_GET_FS, addr, 0),
            Err(SysCallError::EFAULT)
        );
    }

    assert_eq!(sys3(SysNo::ArchPrctl, ARCH_SET_FS, 0, 0), Ok(0));
    assert_eq!(get_fs_base(), 0);
}
