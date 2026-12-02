// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the file system calls.

use super::sys::sys3;
use userlib::{
    FileFlags, FileModes, SeekMode, SysCallError, SysNo, open, opendir, read, seek, truncate,
    unlink, write,
};

/// Checks that seeking follows Linux: the offset is signed and added to the
/// start, the current position or the end of the file, a negative result is
/// an error, and the position can be after the end of the file.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_seek() {
    let path = c"/test_seek";
    let modes = FileModes::READ | FileModes::WRITE;
    let file = open(path, modes, FileFlags::CREATE).unwrap();
    assert_eq!(write(&file, b"0123456789"), Ok(10));

    assert_eq!(seek(&file, 0, SeekMode::Absolute), Ok(0));
    assert_eq!(seek(&file, 3, SeekMode::Relative), Ok(3));
    assert_eq!(seek(&file, -1, SeekMode::Relative), Ok(2));
    assert_eq!(seek(&file, 0, SeekMode::End), Ok(10));
    assert_eq!(seek(&file, -2, SeekMode::End), Ok(8));
    let mut buf = [0u8; 16];
    assert_eq!(read(&file, &mut buf), Ok(2));
    assert_eq!(&buf[..2], b"89");

    // A negative result is an error and the position does not change.
    assert_eq!(
        seek(&file, -1, SeekMode::Absolute),
        Err(SysCallError::EINVAL)
    );
    assert_eq!(seek(&file, -11, SeekMode::End), Err(SysCallError::EINVAL));
    assert_eq!(seek(&file, 0, SeekMode::Relative), Ok(10));

    // The position can be after the end of the file. Reading there returns
    // no data, and writing extends the file with zeros.
    assert_eq!(seek(&file, 20, SeekMode::Absolute), Ok(20));
    assert_eq!(read(&file, &mut buf), Ok(0));
    assert_eq!(write(&file, b"x"), Ok(1));
    assert_eq!(seek(&file, 0, SeekMode::End), Ok(21));
    assert_eq!(seek(&file, 8, SeekMode::Absolute), Ok(8));
    assert_eq!(read(&file, &mut buf), Ok(13));
    assert_eq!(&buf[..13], b"89\0\0\0\0\0\0\0\0\0\0x");

    // The size of a file is limited, so a write far after its end fails.
    assert_eq!(seek(&file, 1 << 40, SeekMode::Absolute), Ok(1 << 40));
    assert_eq!(write(&file, b"x"), Err(SysCallError::EFBIG));

    // The whence is an `unsigned int`, so its high bits are ignored: this is
    // SEEK_SET.
    let fd = u64::from(userlib::Obj::id(&file));
    let ret = super::sys::sys3(userlib::SysNo::Lseek, fd, 4, 1 << 32);
    assert_eq!(ret, Ok(4));

    drop(file);
    unlink(path).unwrap();
}

/// Checks that truncating follows Linux: the file shrinks, or grows with
/// zeros, the file offset does not change, and the call returns 0 or fails
/// with EFBIG for a size above the limit and with EINVAL for a negative
/// length, a file that is not open for writing and a directory.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_truncate() {
    let path = c"/test_truncate";
    let modes = FileModes::READ | FileModes::WRITE;
    let file = open(path, modes, FileFlags::CREATE).unwrap();
    assert_eq!(write(&file, b"0123456789"), Ok(10));

    assert_eq!(truncate(&file, 4), Ok(0));
    assert_eq!(seek(&file, 0, SeekMode::End), Ok(4));
    // The file offset stays where the write left it.
    assert_eq!(seek(&file, 10, SeekMode::Absolute), Ok(10));
    assert_eq!(truncate(&file, 2), Ok(0));
    assert_eq!(seek(&file, 0, SeekMode::Relative), Ok(10));

    assert_eq!(seek(&file, 0, SeekMode::Absolute), Ok(0));
    let mut buf = [0xffu8; 16];
    assert_eq!(read(&file, &mut buf), Ok(2));
    assert_eq!(&buf[..2], b"01");

    // A larger size extends the file with zeros.
    assert_eq!(truncate(&file, 6), Ok(0));
    assert_eq!(seek(&file, 0, SeekMode::Absolute), Ok(0));
    assert_eq!(read(&file, &mut buf), Ok(6));
    assert_eq!(&buf[..6], b"01\0\0\0\0");

    // The size of a file is limited.
    assert_eq!(truncate(&file, 1 << 40), Err(SysCallError::EFBIG));
    assert_eq!(seek(&file, 0, SeekMode::End), Ok(6));

    // A negative length, as a signed value, is invalid, also for a descriptor
    // that is not open.
    assert_eq!(truncate(&file, u64::MAX), Err(SysCallError::EINVAL));
    let ret = sys3(SysNo::Ftruncate, 1000, u64::MAX, 0);
    assert_eq!(ret, Err(SysCallError::EINVAL));
    let ret = sys3(SysNo::Ftruncate, 1000, 0, 0);
    assert_eq!(ret, Err(SysCallError::EBADF));
    drop(file);

    let file = open(path, FileModes::READ, FileFlags::empty()).unwrap();
    assert_eq!(truncate(&file, 0), Err(SysCallError::EINVAL));
    drop(file);

    let dir = opendir(c"/").unwrap();
    assert_eq!(truncate(&dir, 0), Err(SysCallError::EINVAL));
    drop(dir);

    unlink(path).unwrap();
}

/// Checks the errors of I/O on a directory, which follow Linux: reading is
/// EISDIR, writing EBADF and truncating EINVAL.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_directory_io() {
    let dir = opendir(c"/").unwrap();
    let mut buf = [0u8; 8];
    assert_eq!(read(&dir, &mut buf), Err(SysCallError::EISDIR));
    assert_eq!(write(&dir, b"x"), Err(SysCallError::EBADF));
    assert_eq!(truncate(&dir, 0), Err(SysCallError::EINVAL));
}
