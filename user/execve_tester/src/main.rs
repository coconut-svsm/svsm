// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Test for the execve() system call.
//!
//! A successful execve() does not return, so the test runs the program three
//! times. The first run, started by the kernel, checks the error cases and
//! executes the program again with arguments and an environment. The second
//! run checks them and the state of the task, and executes the program a
//! third time without arguments, which the third run checks.

#![no_std]
#![no_main]

use core::ffi::{CStr, c_char};
use core::mem;
use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};
use userlib::*;

declare_main!(main);

/// Path of this program.
const PROGRAM: &CStr = c"/test/execve_tester";

/// Second argument of the second run.
const SECOND: &CStr = c"second";

/// Set by the first run before execve(). A new program starts with all
/// static data initialized again.
static STATE: AtomicU64 = AtomicU64::new(0);

/// Issues a system call with up to three arguments.
fn sys3(nr: SysNo, a: u64, b: u64, c: u64) -> Result<u64, SysCallError> {
    // SAFETY: the callers pass pointers the kernel only reads, or writes as
    // they intend. Pointers that are deliberately invalid make the call fail
    // with EFAULT instead.
    unsafe { syscall3(nr as u64, a, b, c) }
}

/// Executes a program, and returns the error, as execve() only returns if it
/// fails.
fn execve_err(path: &CStr, argv: &[*const c_char], envp: &[*const c_char]) -> SysCallError {
    assert!(argv.last().is_none_or(|p| p.is_null()));
    assert!(envp.last().is_none_or(|p| p.is_null()));
    let argv = if argv.is_empty() {
        ptr::null()
    } else {
        argv.as_ptr()
    };
    let envp = if envp.is_empty() {
        ptr::null()
    } else {
        envp.as_ptr()
    };
    // SAFETY: the arrays are NULL or end with NULL, as checked above. The
    // callers pass C strings in them, or deliberately bad pointers.
    match unsafe { execve(path, argv, envp) } {
        Err(err) => err,
        Ok(never) => match never {},
    }
}

/// Executes a program with the path as its only argument.
fn exec_err(path: &CStr) -> SysCallError {
    match exec(path) {
        Err(err) => err,
        Ok(never) => match never {},
    }
}

/// Checks that execve() fails with `err` for a file with `content`.
fn check_execve_file(path: &CStr, content: &[u8], err: SysCallError) {
    let fd = open(path, FileModes::WRITE, FileFlags::CREATE).unwrap();
    assert_eq!(write(&fd, content), Ok(content.len()));
    drop(fd);
    assert_eq!(exec_err(path), err);
    assert_eq!(unlink(path), Ok(()));
}

/// Returns an ELF file with the entry point `entry`, which loads all of it
/// and needs an interpreter if `interp` is set.
fn test_elf(entry: u64, interp: bool) -> [u8; 0x200] {
    let mut buf = [0u8; 0x200];
    buf[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    // ET_EXEC, EM_X86_64, EV_CURRENT, the entry point and the program
    // headers right after the ELF header.
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    let phdrs: &[(u32, u64, u64)] = if interp {
        &[(1, 0, 0x200), (3, 0x180, 0x10)]
    } else {
        &[(1, 0, 0x200)]
    };
    buf[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    // PT_LOAD of the whole file, and PT_INTERP naming a path in it.
    for (i, &(p_type, offset, filesz)) in phdrs.iter().enumerate() {
        let phdr = &mut buf[64 + i * 56..64 + (i + 1) * 56];
        phdr[0..4].copy_from_slice(&p_type.to_le_bytes());
        phdr[4..8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        phdr[8..16].copy_from_slice(&offset.to_le_bytes());
        phdr[16..24].copy_from_slice(&(0x40_0000 + offset).to_le_bytes());
        phdr[32..40].copy_from_slice(&filesz.to_le_bytes());
        phdr[40..48].copy_from_slice(&filesz.to_le_bytes());
    }
    buf[0x180..0x18f].copy_from_slice(b"/lib/ld.so.1\0\0\0");
    buf
}

/// Returns the FS base of the task.
fn fs_base() -> u64 {
    let mut base = u64::MAX;
    assert_eq!(
        sys3(SysNo::ArchPrctl, ARCH_GET_FS, &raw mut base as u64, 0),
        Ok(0)
    );
    base
}

fn first_run() -> u32 {
    log::info!("Checking execve() errors");
    assert_eq!(exec_err(c"/execve_tester.none"), SysCallError::ENOENT);
    assert_eq!(exec_err(c""), SysCallError::ENOENT);
    assert_eq!(
        sys3(SysNo::Execve, 0x0001_0000_0000_0000, 0, 0),
        Err(SysCallError::EFAULT)
    );
    // Only regular files can be executed.
    assert_eq!(exec_err(c"/test"), SysCallError::EACCES);
    check_execve_file(c"/execve_tester.empty", b"", SysCallError::ENOEXEC);
    check_execve_file(
        c"/execve_tester.txt",
        b"not an ELF file",
        SysCallError::ENOEXEC,
    );
    // The SVSM has no dynamic linker.
    check_execve_file(
        c"/execve_tester.interp",
        &test_elf(0x40_0000, true),
        SysCallError::ENOEXEC,
    );
    // An entry point outside of user memory, also a non-canonical one.
    for entry in [0x0000_8000_0000_0000, 0xffff_8000_0000_0000] {
        check_execve_file(
            c"/execve_tester.entry",
            &test_elf(entry, false),
            SysCallError::ENOEXEC,
        );
    }

    // A file that is open for writing cannot be executed.
    let busy = c"/execve_tester.busy";
    let writer = open(busy, FileModes::WRITE, FileFlags::CREATE).unwrap();
    assert_eq!(exec_err(busy), SysCallError::ETXTBSY);
    drop(writer);
    assert_eq!(unlink(busy), Ok(()));

    // The binary is opened before the arguments are read.
    assert_eq!(
        sys3(
            SysNo::Execve,
            c"/execve_tester.none".as_ptr() as u64,
            0x0001_0000_0000_0000,
            0
        ),
        Err(SysCallError::ENOENT)
    );

    // Bad pointers to the arrays or in them.
    let path = PROGRAM.as_ptr() as u64;
    assert_eq!(
        sys3(SysNo::Execve, path, 0x0001_0000_0000_0000, 0),
        Err(SysCallError::EFAULT)
    );
    assert_eq!(
        sys3(SysNo::Execve, path, 0, 0x0001_0000_0000_0000),
        Err(SysCallError::EFAULT)
    );
    let bad = 0x0001_0000_0000_0000 as *const c_char;
    assert_eq!(
        execve_err(PROGRAM, &[PROGRAM.as_ptr(), bad, ptr::null()], &[]),
        SysCallError::EFAULT
    );
    // The arguments and the environment do not fit on the stack.
    let mut long = [b'x'; 17 * 1024];
    long[long.len() - 1] = 0;
    let long = CStr::from_bytes_with_nul(&long).unwrap();
    assert_eq!(
        execve_err(
            PROGRAM,
            &[PROGRAM.as_ptr(), long.as_ptr(), ptr::null()],
            &[]
        ),
        SysCallError::E2BIG
    );
    assert_eq!(
        execve_err(
            PROGRAM,
            &[PROGRAM.as_ptr(), ptr::null()],
            &[long.as_ptr(), ptr::null()]
        ),
        SysCallError::E2BIG
    );

    // Leave a file descriptor open at position 8, which survives execve(),
    // and pass its number to the second run.
    let file = open(
        c"/execve_tester.fd",
        FileModes::READ | FileModes::WRITE,
        FileFlags::CREATE,
    )
    .unwrap();
    assert_eq!(write(&file, &[0u8; 8]), Ok(8));
    assert!(file.id() < 10);
    let fd = [b'0' + file.id() as u8, 0];
    let fd = CStr::from_bytes_with_nul(&fd).unwrap();
    mem::forget(file);

    // A thread pointer, which the new program does not inherit.
    static TCB: u64 = 0;
    assert_eq!(
        sys3(SysNo::ArchPrctl, ARCH_SET_FS, &raw const TCB as u64, 0),
        Ok(0)
    );

    log::info!("Executing {PROGRAM:?} with arguments");
    STATE.store(1, Ordering::Relaxed);
    let argv = [c"execve_tester", SECOND, fd].map(CStr::as_ptr);
    let err = execve_err(
        PROGRAM,
        &[argv[0], argv[1], argv[2], ptr::null()],
        &[c"KEY=value".as_ptr(), c"EMPTY=".as_ptr(), ptr::null()],
    );
    panic!("execve() failed with {err:?}");
}

fn second_run(fd: &CStr) -> u32 {
    log::info!("Checking the state after execve()");
    assert_eq!(STATE.load(Ordering::Relaxed), 0);
    assert_eq!(fs_base(), 0);

    // The running binary cannot be written.
    assert_eq!(
        open(PROGRAM, FileModes::WRITE, FileFlags::empty()).unwrap_err(),
        SysCallError::ETXTBSY
    );

    let mut env = env();
    assert_eq!(env.next(), Some(c"KEY=value"));
    assert_eq!(env.next(), Some(c"EMPTY="));
    assert_eq!(env.next(), None);

    // AT_EXECFN is the path the program was executed with.
    let execfn = getauxval(AT_EXECFN).unwrap();
    // SAFETY: AT_EXECFN points to a C string on the initial stack.
    assert_eq!(unsafe { CStr::from_ptr(execfn as *const c_char) }, PROGRAM);
    assert_eq!(getauxval(AT_PAGESZ), Some(4096));
    assert!(getauxval(AT_RANDOM).is_some_and(|p| p != 0));

    // The file descriptor of the first run is still open, at the same
    // position.
    let fd = u64::from(fd.to_bytes()[0] - b'0');
    assert_eq!(sys3(SysNo::Lseek, fd, 0, SeekMode::Relative as u64), Ok(8));
    assert_eq!(sys3(SysNo::Close, fd, 0, 0), Ok(0));
    assert_eq!(unlink(c"/execve_tester.fd"), Ok(()));

    log::info!("Executing {PROGRAM:?} without arguments");
    let err = execve_err(PROGRAM, &[], &[]);
    panic!("execve() failed with {err:?}");
}

fn third_run() -> u32 {
    // A program executed without arguments gets an empty one.
    assert_eq!(args().count(), 1);
    assert_eq!(env().count(), 0);
    log::info!("execve() tests passed");

    // The kernel log does not depend on the standard descriptors, which the
    // program can close: the exit message still shows up.
    assert_eq!(sys3(SysNo::Close, STDOUT_FILENO.into(), 0, 0), Ok(0));
    assert_eq!(sys3(SysNo::Close, STDERR_FILENO.into(), 0, 0), Ok(0));
    0
}

fn main() -> u32 {
    let mut args = args();
    let argv0 = args.next().unwrap();
    match (args.next(), args.next()) {
        (Some(second), Some(fd)) if second == SECOND => second_run(fd),
        _ if argv0.is_empty() => third_run(),
        _ => first_run(),
    }
}
