// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! The arguments, the environment and the auxiliary vector, which the kernel
//! passes to the program on its initial stack, like Linux.

use core::ffi::{CStr, c_char};
use core::sync::atomic::{AtomicPtr, Ordering};
use core::{ptr, slice};
use syscall::AT_NULL;

/// The stack pointer at the entry point, which points to `argc`
static INITIAL_SP: AtomicPtr<u64> = AtomicPtr::new(ptr::null_mut());

/// Records the stack pointer at the entry point. Only `_start` calls it.
///
/// # Safety
///
/// `sp` must point to the initial stack that the kernel set up, and the
/// program must not write to that stack above `sp`.
#[doc(hidden)]
pub unsafe fn set_initial_sp(sp: *mut u64) {
    INITIAL_SP.store(sp, Ordering::Relaxed);
}

/// The arrays on the initial stack, each without the entry that ends it
struct InitialStack {
    argv: &'static [u64],
    envp: &'static [u64],
    auxv: &'static [u64],
}

/// Finds the arrays on the initial stack. They are empty before `_start`
/// recorded the stack pointer.
fn initial_stack() -> InitialStack {
    let sp = INITIAL_SP.load(Ordering::Relaxed);
    if sp.is_null() {
        return InitialStack {
            argv: &[],
            envp: &[],
            auxv: &[],
        };
    }
    // SAFETY: `sp` points to the initial stack, so to `argc`, followed by
    // `argv` and NULL, `envp` and NULL and the auxiliary vector ending with
    // AT_NULL. Nothing writes to that memory.
    unsafe {
        let argc = *sp as usize;
        let argv = sp.add(1);
        let envp = argv.add(argc + 1);
        let mut envc = 0;
        while *envp.add(envc) != 0 {
            envc += 1;
        }
        let auxv = envp.add(envc + 1);
        let mut auxv_len = 0;
        while *auxv.add(auxv_len) != AT_NULL {
            auxv_len += 2;
        }
        InitialStack {
            argv: slice::from_raw_parts(argv, argc),
            envp: slice::from_raw_parts(envp, envc),
            auxv: slice::from_raw_parts(auxv, auxv_len),
        }
    }
}

/// Returns the strings that an array of string pointers points to.
fn strings(array: &'static [u64]) -> impl Iterator<Item = &'static CStr> {
    array.iter().map(|&p| {
        // SAFETY: the kernel puts pointers to NUL-terminated strings on the
        // initial stack, which nothing writes to.
        unsafe { CStr::from_ptr(p as *const c_char) }
    })
}

/// Returns the arguments of the program.
pub fn args() -> impl Iterator<Item = &'static CStr> {
    strings(initial_stack().argv)
}

/// Returns the environment of the program, as `NAME=value` strings.
pub fn env() -> impl Iterator<Item = &'static CStr> {
    strings(initial_stack().envp)
}

/// Returns the value of the entry of the auxiliary vector with the given
/// type, like `getauxval()`, or [`None`] if there is none.
pub fn getauxval(kind: u64) -> Option<u64> {
    initial_stack()
        .auxv
        .chunks_exact(2)
        .find(|entry| entry[0] == kind)
        .map(|entry| entry[1])
}
