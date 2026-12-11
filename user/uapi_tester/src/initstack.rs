// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the initial stack, which the kernel sets up like Linux: the
//! arguments, the environment and the auxiliary vector.

use userlib::{
    AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_GID, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM,
    AT_RANDOM, AT_SECURE, AT_UID, args, env, getauxval,
};

/// Type of a program header that the kernel loads
const PT_LOAD: u32 = 1;

/// Type of the program header of the program header table
const PT_PHDR: u32 = 6;

unsafe extern "C" {
    /// The entry point, defined by `userlib::declare_main!`
    fn _start() -> !;
}

/// Returns the address of the entry point.
fn entry() -> u64 {
    _start as *const () as u64
}

/// Checks that the program gets its path as the only argument, and that
/// AT_EXECFN points to the same path.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_args() {
    let mut args = args();
    let path = args.next().unwrap();
    assert!(path.to_bytes().ends_with(b"/uapi_tester"));
    assert!(args.next().is_none());

    let execfn = getauxval(AT_EXECFN).unwrap() as *const core::ffi::c_char;
    // SAFETY: AT_EXECFN points to a NUL-terminated string on the initial
    // stack.
    assert_eq!(unsafe { core::ffi::CStr::from_ptr(execfn) }, path);
}

/// Checks that the environment is empty.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_env() {
    assert!(env().next().is_none());
}

/// Checks the auxiliary vector entries with fixed values, and that an entry
/// the kernel does not provide is missing.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_auxv() {
    assert_eq!(getauxval(AT_PAGESZ), Some(4096));
    assert_eq!(getauxval(AT_ENTRY), Some(entry()));
    for kind in [AT_UID, AT_EUID, AT_GID, AT_EGID, AT_SECURE] {
        assert_eq!(getauxval(kind), Some(0));
    }
    // AT_BASE, as there is no program interpreter.
    assert_eq!(getauxval(7), None);
}

/// Checks that AT_PHDR points to the program headers of the program: the
/// table loads itself and a segment loads the entry point.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_auxv_phdrs() {
    let phdrs = getauxval(AT_PHDR).unwrap();
    let phent = getauxval(AT_PHENT).unwrap();
    let phnum = getauxval(AT_PHNUM).unwrap();
    assert_eq!(phent, 56);
    assert!(phnum > 0);

    let entry = entry();
    let mut found_phdr = false;
    let mut found_entry = false;
    for i in 0..phnum {
        let phdr = (phdrs + i * phent) as *const u64;
        // SAFETY: AT_PHDR and AT_PHNUM describe the program header table,
        // which a loaded segment contains. A program header starts with the
        // 32-bit type, the flags and the file offset, then the virtual
        // address and, at offset 40, the size in memory.
        let (p_type, p_vaddr, p_memsz) = unsafe { (*phdr as u32, *phdr.add(2), *phdr.add(5)) };
        match p_type {
            PT_PHDR => {
                assert_eq!(p_vaddr, phdrs);
                found_phdr = true;
            }
            PT_LOAD if (p_vaddr..p_vaddr + p_memsz).contains(&entry) => found_entry = true,
            _ => {}
        }
    }
    assert!(found_phdr);
    assert!(found_entry);
}

/// Checks that AT_RANDOM points to 16 readable bytes, which are not all zero.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_auxv_random() {
    let random = getauxval(AT_RANDOM).unwrap() as *const [u8; 16];
    // SAFETY: AT_RANDOM points to 16 bytes on the initial stack.
    let bytes = unsafe { *random };
    assert_ne!(bytes, [0; 16]);
}
