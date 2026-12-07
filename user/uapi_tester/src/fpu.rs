// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the FPU and SSE state a task starts with.

use core::arch::asm;

/// Default value of MXCSR on x86-64, as Linux starts programs with: all SIMD
/// floating-point exceptions masked and rounding to nearest
const MXCSR_DEFAULT: u32 = 0x1f80;

/// Default value of the x87 control word: all exceptions masked, 64-bit
/// precision and rounding to nearest
const FCW_DEFAULT: u16 = 0x037f;

/// Checks that the task started with the default MXCSR and x87 control word,
/// as a program expects at its entry point.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_initial_fpu_control() {
    let mut mxcsr = 0u32;
    let mut fcw = 0u16;
    // SAFETY: the instructions only store the control registers to the
    // local variables.
    unsafe {
        asm!("stmxcsr [{}]", in(reg) &raw mut mxcsr, options(nostack));
        asm!("fnstcw [{}]", in(reg) &raw mut fcw, options(nostack));
    }
    assert_eq!(mxcsr, MXCSR_DEFAULT, "MXCSR {mxcsr:#x}");
    assert_eq!(fcw, FCW_DEFAULT, "FCW {fcw:#x}");
}
