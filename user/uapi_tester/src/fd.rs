// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the file descriptors of a task.

use super::sys::{sys1, sys3};
use userlib::{
    FileFlags, FileModes, IoVec, Obj, SeekMode, SysCallError, SysNo, UIO_MAXIOV, open, read, seek,
    unlink,
};

/// Checks that standard output and standard error, the file descriptors 1 and
/// 2, are the log and accept writes, and that standard input, the file
/// descriptor 0, is open, always at the end and not writable.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_log_descriptors() {
    let msg = b"test_log_descriptors\n";

    for fd in [1, 2] {
        let ret = sys3(SysNo::Write, fd, msg.as_ptr() as u64, msg.len() as u64).unwrap();
        assert_eq!(ret, msg.len() as u64);
    }

    let ret = sys3(SysNo::Write, 0, msg.as_ptr() as u64, msg.len() as u64);
    assert_eq!(ret, Err(SysCallError::EBADF));

    let mut buf = [0u8; 8];
    let ret = sys3(SysNo::Read, 0, buf.as_mut_ptr() as u64, buf.len() as u64);
    assert_eq!(ret, Ok(0));
}

fn writev(fd: u64, iov: &[IoVec]) -> Result<u64, SysCallError> {
    sys3(SysNo::Writev, fd, iov.as_ptr() as u64, iov.len() as u64)
}

fn iov(buf: &[u8]) -> IoVec {
    IoVec {
        iov_base: buf.as_ptr() as u64,
        iov_len: buf.len() as u64,
    }
}

/// Checks `writev()`: the buffers are written in order, empty ones are
/// skipped, a bad buffer after some data returns the data written, and the
/// errors are the ones of Linux.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_writev() {
    let path = c"/test_writev";
    let file = open(path, FileModes::READ | FileModes::WRITE, FileFlags::CREATE).unwrap();
    let fd = u64::from(file.id());

    let iovs = [iov(b"hello, "), iov(b""), iov(b"world\n")];
    assert_eq!(writev(fd, &iovs), Ok(13));
    assert_eq!(writev(fd, &[]), Ok(0));

    seek(&file, 0, SeekMode::Absolute).unwrap();
    let mut buf = [0u8; 32];
    assert_eq!(read(&file, &mut buf), Ok(13));
    assert_eq!(&buf[..13], b"hello, world\n");

    // The log accepts it too, like a program that prints to standard output.
    assert_eq!(writev(1, &iovs), Ok(13));

    // A bad buffer fails the call, unless data was written before it.
    let bad = IoVec {
        iov_base: 0x1000,
        iov_len: 8,
    };
    assert_eq!(writev(fd, &[bad]), Err(SysCallError::EFAULT));
    assert_eq!(writev(fd, &[iov(b"ok"), bad, iov(b"not written")]), Ok(2));
    // A bad array of buffers is an error too.
    let ret = sys3(SysNo::Writev, fd, 0x1000, 2);
    assert_eq!(ret, Err(SysCallError::EFAULT));

    // Too many buffers, or a length that does not fit a signed value.
    let many = [iov(b"x"); UIO_MAXIOV + 1];
    assert_eq!(writev(fd, &many), Err(SysCallError::EINVAL));
    let huge = [
        iov(b"x"),
        IoVec {
            iov_base: 0,
            iov_len: u64::MAX,
        },
    ];
    assert_eq!(writev(fd, &huge), Err(SysCallError::EINVAL));
    // A total over the cap of one write shortens the buffers after the cap,
    // so it is no error. The log copies piece by piece, where a ramfs file
    // would first make room for the whole length.
    let capped = [
        iov(b"capped\n"),
        IoVec {
            iov_base: 0x1000,
            iov_len: i64::MAX as u64,
        },
    ];
    assert_eq!(writev(1, &capped), Ok(7));

    // A descriptor that is not open.
    assert_eq!(writev(1000, &iovs), Err(SysCallError::EBADF));

    drop(file);
    unlink(path).unwrap();
}

/// Checks that `writev()` on a descriptor that is not open for writing fails,
/// also when there is nothing to write, like on Linux.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_writev_read_only() {
    let path = c"/test_writev_read_only";
    drop(open(path, FileModes::WRITE, FileFlags::CREATE).unwrap());
    let file = open(path, FileModes::READ, FileFlags::empty()).unwrap();

    for fd in [0, u64::from(file.id())] {
        assert_eq!(writev(fd, &[]), Err(SysCallError::EBADF));
        assert_eq!(writev(fd, &[iov(b""), iov(b"")]), Err(SysCallError::EBADF));
        assert_eq!(writev(fd, &[iov(b"x")]), Err(SysCallError::EBADF));
    }

    drop(file);
    unlink(path).unwrap();
}

/// Checks that `writev()` checks every buffer before it writes: a buffer
/// outside of user memory fails the call, and nothing is written, while a
/// buffer in user memory that faults ends it after the data before it. The
/// buffers are written as one write, at one file position.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_writev_checks_all_buffers() {
    let path = c"/test_writev_checks";
    let file = open(path, FileModes::READ | FileModes::WRITE, FileFlags::CREATE).unwrap();
    let fd = u64::from(file.id());

    let kernel = IoVec {
        iov_base: 0xffff_8000_0000_0000,
        iov_len: 8,
    };
    let non_canonical = IoVec {
        iov_base: 0x0001_0000_0000_1000,
        iov_len: 8,
    };
    for bad in [kernel, non_canonical] {
        assert_eq!(writev(fd, &[iov(b"first"), bad]), Err(SysCallError::EFAULT));
        assert_eq!(seek(&file, 0, SeekMode::End), Ok(0));
    }

    // An unmapped page in user memory is only found while copying.
    let unmapped = IoVec {
        iov_base: 0x1000,
        iov_len: 8,
    };
    assert_eq!(writev(fd, &[iov(b"first"), unmapped]), Ok(5));
    assert_eq!(seek(&file, 0, SeekMode::Relative), Ok(5));

    // The next write continues after all the buffers of the last one.
    assert_eq!(writev(fd, &[iov(b"-a"), iov(b"-b")]), Ok(4));
    assert_eq!(seek(&file, 0, SeekMode::Relative), Ok(9));
    seek(&file, 0, SeekMode::Absolute).unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(read(&file, &mut buf), Ok(9));
    assert_eq!(&buf[..9], b"first-a-b");

    drop(file);
    unlink(path).unwrap();
}

/// Checks that closing a file descriptor that is not open fails with EBADF,
/// like on Linux, also when it was already closed.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_close_bad_descriptor() {
    let bad = sys1(SysNo::Close, 1000);
    assert_eq!(bad, Err(SysCallError::EBADF));

    let path = c"/test_close_bad_descriptor";
    let file = open(path, FileModes::WRITE, FileFlags::CREATE).unwrap();
    let fd = u64::from(file.id());
    // Dropping the handle closes the file descriptor.
    drop(file);
    let again = sys1(SysNo::Close, fd);
    assert_eq!(again, Err(SysCallError::EBADF));

    unlink(path).unwrap();
}

/// Checks that the binary of a running program cannot be opened for writing,
/// like on Linux, but for reading.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_running_binary_is_busy() {
    let path = c"/test/uapi_tester";
    let size = |file| seek(&file, 0, SeekMode::End).unwrap();
    let before = size(open(path, FileModes::READ, FileFlags::empty()).unwrap());
    for mode in [
        FileModes::WRITE,
        FileModes::READ | FileModes::WRITE,
        FileModes::READ | FileModes::TRUNC,
    ] {
        assert_eq!(
            open(path, mode, FileFlags::empty()).unwrap_err(),
            SysCallError::ETXTBSY
        );
    }
    // The binary was not truncated.
    assert_eq!(
        size(open(path, FileModes::READ, FileFlags::empty()).unwrap()),
        before
    );
}
