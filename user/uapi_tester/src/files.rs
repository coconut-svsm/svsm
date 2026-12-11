// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! Tests for the file system calls.

use super::sys::{sys1, sys3, sys4};
use core::ffi::CStr;
use userlib::{
    AT_FDCWD, AT_REMOVEDIR, DT_DIR, DT_REG, DirEnt, FileFlags, FileModes, FileType, FsObjHandle,
    O_ACCMODE, O_APPEND, O_CREAT, O_DIRECTORY, O_EXCL, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    PATH_MAX, SeekMode, SysCallError, SysNo, mkdir, open, opendir, read, readdir, rmdir, seek,
    truncate, unlink, write,
};

/// Returns the result of a system call as the value in rax: the return value,
/// or the negative error number.
fn rax(ret: Result<u64, SysCallError>) -> i64 {
    ret.map_or_else(|e| e as i64, |v| v as i64)
}

/// Opens a path with the open system call, which works like `openat()`, and
/// returns the file descriptor, or the negative error number.
fn raw_open(dirfd: i32, path: &CStr, flags: u32) -> i64 {
    let dirfd = i64::from(dirfd) as u64;
    rax(sys4(
        SysNo::Openat,
        dirfd,
        path.as_ptr() as u64,
        flags.into(),
        0,
    ))
}

/// Closes a file descriptor.
fn raw_close(fd: i64) {
    assert_eq!(sys1(SysNo::Close, fd as u64), Ok(0));
}

/// Reads from a file descriptor, and returns the number of bytes or the
/// negative error number.
fn raw_read(fd: i64, buf: &mut [u8]) -> i64 {
    rax(sys3(
        SysNo::Read,
        fd as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    ))
}

/// Writes to a file descriptor, and returns the number of bytes or the
/// negative error number.
fn raw_write(fd: i64, buf: &[u8]) -> i64 {
    rax(sys3(
        SysNo::Write,
        fd as u64,
        buf.as_ptr() as u64,
        buf.len() as u64,
    ))
}

/// Returns the negative value of an error, as the system calls return it.
fn err(error: SysCallError) -> i64 {
    error as i64
}

/// Checks that seeking follows Linux: the offset is signed and added to the
/// start, the current position or the end of the file, a negative result is
/// an error, and the position can be after the end of the file. SEEK_DATA and
/// SEEK_HOLE find the data and the hole at the end of the file.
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

    // A file has no holes: data is anywhere inside it, and the only hole is at
    // its end. Outside the file there is neither.
    assert_eq!(seek(&file, 0, SeekMode::Data), Ok(0));
    assert_eq!(seek(&file, 12, SeekMode::Data), Ok(12));
    assert_eq!(seek(&file, 0, SeekMode::Hole), Ok(21));
    assert_eq!(seek(&file, 20, SeekMode::Hole), Ok(21));
    assert_eq!(seek(&file, 3, SeekMode::Absolute), Ok(3));
    assert_eq!(seek(&file, 21, SeekMode::Data), Err(SysCallError::ENXIO));
    assert_eq!(seek(&file, 21, SeekMode::Hole), Err(SysCallError::ENXIO));
    assert_eq!(seek(&file, -1, SeekMode::Data), Err(SysCallError::ENXIO));
    assert_eq!(seek(&file, 0, SeekMode::Relative), Ok(3));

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

/// Checks that the access mode of the open system call is enforced like on
/// Linux: reads and writes that the mode does not allow fail with EBADF, also
/// for a file that the call creates.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_access_modes() {
    let path = c"/test_open_access_modes";
    let mut buf = [0u8; 8];

    let fd = raw_open(AT_FDCWD, path, O_WRONLY | O_CREAT);
    assert!(fd >= 0);
    assert_eq!(raw_write(fd, b"abc"), 3);
    assert_eq!(raw_read(fd, &mut buf), err(SysCallError::EBADF));
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, path, O_RDONLY);
    assert!(fd >= 0);
    assert_eq!(raw_read(fd, &mut buf), 3);
    assert_eq!(raw_write(fd, b"x"), err(SysCallError::EBADF));
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, path, O_RDWR);
    assert!(fd >= 0);
    assert_eq!(raw_write(fd, b"def"), 3);
    assert_eq!(raw_read(fd, &mut buf), 0);
    raw_close(fd);

    // A file created for reading is not open for writing.
    let other = c"/test_open_access_modes_ro";
    let fd = raw_open(AT_FDCWD, other, O_RDONLY | O_CREAT);
    assert!(fd >= 0);
    assert_eq!(raw_write(fd, b"x"), err(SysCallError::EBADF));
    raw_close(fd);

    // The access mode 3, like on Linux, is for a descriptor that is used for
    // neither reading nor writing.
    let fd = raw_open(AT_FDCWD, path, O_ACCMODE);
    assert!(fd >= 0);
    assert_eq!(raw_read(fd, &mut buf), err(SysCallError::EBADF));
    assert_eq!(raw_write(fd, b"x"), err(SysCallError::EBADF));
    raw_close(fd);

    unlink(path).unwrap();
    unlink(other).unwrap();
}

/// Checks the errors of creating files with the open system call: a file that
/// does not exist is only created with O_CREAT, O_EXCL fails if it exists,
/// and the path must have a parent directory and no file as a directory.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_create_flags() {
    let path = c"/test_open_create_flags";

    assert_eq!(
        raw_open(AT_FDCWD, path, O_RDONLY),
        err(SysCallError::ENOENT)
    );

    let fd = raw_open(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL);
    assert!(fd >= 0);
    raw_close(fd);
    assert_eq!(
        raw_open(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL),
        err(SysCallError::EEXIST)
    );
    // Without O_EXCL, O_CREAT opens an existing file.
    let fd = raw_open(AT_FDCWD, path, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);

    assert_eq!(
        raw_open(AT_FDCWD, c"/no_such_dir/file", O_RDWR | O_CREAT),
        err(SysCallError::ENOENT)
    );
    assert_eq!(
        raw_open(AT_FDCWD, c"/test_open_create_flags/file", O_RDONLY),
        err(SysCallError::ENOTDIR)
    );
    assert_eq!(raw_open(AT_FDCWD, c"", O_RDONLY), err(SysCallError::ENOENT));

    // A directory is not created with O_CREAT, and nothing is left behind.
    let dir = c"/test_open_create_flags_dir";
    assert_eq!(
        raw_open(AT_FDCWD, dir, O_RDONLY | O_CREAT | O_DIRECTORY),
        err(SysCallError::EINVAL)
    );
    assert_eq!(raw_open(AT_FDCWD, dir, O_RDONLY), err(SysCallError::ENOENT));

    unlink(path).unwrap();
}

/// Checks that a path longer than PATH_MAX fails with ENAMETOOLONG.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_path_length() {
    // PATH_MAX includes the NUL, so this path is one byte too long.
    let mut path = [b'a'; PATH_MAX + 1];
    path[0] = b'/';
    path[PATH_MAX] = 0;
    let too_long = CStr::from_bytes_with_nul(&path).unwrap();
    assert_eq!(
        raw_open(AT_FDCWD, too_long, O_RDONLY),
        err(SysCallError::ENAMETOOLONG)
    );
}

/// Checks the limit of the length of a name: a name of 255 bytes works, a
/// longer one fails with ENAMETOOLONG, also with O_CREAT and mkdir().
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_name_length() {
    // The path is a slash, the name and a NUL.
    let mut path = [b'a'; 258];
    path[0] = b'/';

    path[257] = 0;
    let too_long = CStr::from_bytes_with_nul(&path[..258]).unwrap();
    assert_eq!(
        raw_open(AT_FDCWD, too_long, O_RDONLY),
        err(SysCallError::ENAMETOOLONG)
    );
    assert_eq!(
        raw_open(AT_FDCWD, too_long, O_RDWR | O_CREAT),
        err(SysCallError::ENAMETOOLONG)
    );
    assert_eq!(mkdir(too_long), Err(SysCallError::ENAMETOOLONG));

    path[256] = 0;
    let longest = CStr::from_bytes_with_nul(&path[..257]).unwrap();
    let fd = raw_open(AT_FDCWD, longest, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);
    unlink(longest).unwrap();
}

/// Checks O_TRUNC and O_APPEND: O_TRUNC empties the file, and with O_APPEND
/// every write goes to the end of the file, also after seeking to the start.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_trunc_append() {
    let path = c"/test_open_trunc_append";
    let mut buf = [0u8; 16];

    let fd = raw_open(AT_FDCWD, path, O_WRONLY | O_CREAT);
    assert_eq!(raw_write(fd, b"abcdef"), 6);
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, path, O_WRONLY | O_APPEND);
    assert_eq!(raw_write(fd, b"12"), 2);
    assert_eq!(sys3(SysNo::Lseek, fd as u64, 0, 0), Ok(0));
    assert_eq!(raw_write(fd, b"34"), 2);
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, path, O_RDONLY);
    assert_eq!(raw_read(fd, &mut buf), 10);
    assert_eq!(&buf[..10], b"abcdef1234");
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, path, O_WRONLY | O_TRUNC);
    assert!(fd >= 0);
    raw_close(fd);
    let fd = raw_open(AT_FDCWD, path, O_RDONLY);
    assert_eq!(raw_read(fd, &mut buf), 0);
    raw_close(fd);

    // Like on Linux, O_TRUNC also empties a file opened for reading.
    let fd = raw_open(AT_FDCWD, path, O_RDWR);
    assert_eq!(raw_write(fd, b"xyz"), 3);
    raw_close(fd);
    let fd = raw_open(AT_FDCWD, path, O_RDONLY | O_TRUNC);
    assert_eq!(raw_read(fd, &mut buf), 0);
    raw_close(fd);

    unlink(path).unwrap();
}

/// Checks opening directories: a directory can be opened for reading, but
/// not read, and not for writing or with the access mode 3; O_DIRECTORY
/// needs a directory; and a relative path is resolved from the directory
/// descriptor, unless it is an absolute path.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_open_directory() {
    let dir = c"/test_open_directory";
    let file = c"/test_open_directory/file";
    let mut buf = [0u8; 8];

    mkdir(dir).unwrap();
    let fd = raw_open(AT_FDCWD, file, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);

    let dirfd = raw_open(AT_FDCWD, dir, O_RDONLY);
    assert!(dirfd >= 0);
    assert_eq!(raw_read(dirfd, &mut buf), err(SysCallError::EISDIR));
    assert_eq!(raw_write(dirfd, b"x"), err(SysCallError::EBADF));
    raw_close(dirfd);

    assert_eq!(raw_open(AT_FDCWD, dir, O_WRONLY), err(SysCallError::EISDIR));
    assert_eq!(raw_open(AT_FDCWD, dir, O_RDWR), err(SysCallError::EISDIR));
    assert_eq!(
        raw_open(AT_FDCWD, dir, O_ACCMODE),
        err(SysCallError::EISDIR)
    );
    assert_eq!(
        raw_open(AT_FDCWD, dir, O_RDONLY | O_TRUNC),
        err(SysCallError::EISDIR)
    );
    assert_eq!(
        raw_open(AT_FDCWD, dir, O_RDONLY | O_CREAT),
        err(SysCallError::EISDIR)
    );
    assert_eq!(
        raw_open(AT_FDCWD, file, O_RDONLY | O_DIRECTORY),
        err(SysCallError::ENOTDIR)
    );

    let dirfd = raw_open(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY);
    assert!(dirfd >= 0);
    let fd = raw_open(dirfd as i32, c"file", O_RDONLY);
    assert!(fd >= 0);
    raw_close(fd);
    // An absolute path does not use the directory descriptor.
    let fd = raw_open(dirfd as i32, file, O_RDONLY);
    assert!(fd >= 0);
    raw_close(fd);
    raw_close(dirfd);

    // A descriptor that is not open, or not a directory.
    assert_eq!(raw_open(1000, c"file", O_RDONLY), err(SysCallError::EBADF));
    let filefd = raw_open(AT_FDCWD, file, O_RDONLY);
    assert_eq!(
        raw_open(filefd as i32, c"other", O_RDONLY),
        err(SysCallError::ENOTDIR)
    );
    raw_close(filefd);

    unlink(file).unwrap();
    rmdir(dir).unwrap();
}

/// Checks that opening a directory with opendir() fails for a path that does
/// not exist and for a file.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_opendir() {
    let dir = c"/test_opendir";
    let file = c"/test_opendir/file";

    mkdir(dir).unwrap();
    let fd = raw_open(AT_FDCWD, file, O_RDWR | O_CREAT);
    raw_close(fd);

    drop(opendir(dir).unwrap());
    assert_eq!(
        opendir(c"/test_opendir/none").err(),
        Some(SysCallError::ENOENT)
    );
    assert_eq!(opendir(file).err(), Some(SysCallError::ENOTDIR));

    unlink(file).unwrap();
    rmdir(dir).unwrap();
}

/// Checks the errors of creating directories, which follow Linux: EEXIST,
/// ENOENT and ENOTDIR.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_mkdir_errors() {
    let dir = c"/test_mkdir_errors";
    let file = c"/test_mkdir_errors/file";

    mkdir(dir).unwrap();
    assert_eq!(mkdir(dir), Err(SysCallError::EEXIST));
    assert_eq!(mkdir(c"/"), Err(SysCallError::EEXIST));
    assert_eq!(mkdir(c"/no_such_dir/sub"), Err(SysCallError::ENOENT));

    let fd = raw_open(AT_FDCWD, file, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);
    assert_eq!(
        mkdir(c"/test_mkdir_errors/file/sub"),
        Err(SysCallError::ENOTDIR)
    );

    unlink(file).unwrap();
    rmdir(dir).unwrap();
}

/// Checks that mkdirat() resolves a relative path from the directory
/// descriptor.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_mkdir_at() {
    let dir = c"/test_mkdir_at";
    mkdir(dir).unwrap();
    let dirfd = raw_open(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY);
    assert!(dirfd >= 0);
    let dirfd_arg = dirfd as u64;

    let ret = sys3(SysNo::Mkdirat, dirfd_arg, c"sub".as_ptr() as u64, 0);
    assert_eq!(ret, Ok(0));
    // The directory was created in the directory the descriptor refers to.
    let fd = raw_open(AT_FDCWD, c"/test_mkdir_at/sub", O_RDONLY | O_DIRECTORY);
    assert!(fd >= 0);
    raw_close(fd);

    // A descriptor that is not open.
    let ret = sys3(SysNo::Mkdirat, 1000, c"sub".as_ptr() as u64, 0);
    assert_eq!(ret, Err(SysCallError::EBADF));

    raw_close(dirfd);
    rmdir(c"/test_mkdir_at/sub").unwrap();
    rmdir(dir).unwrap();
}

/// Checks the errors of removing directories and files, which follow Linux:
/// EISDIR, ENOTDIR, ENOTEMPTY, EBUSY and ENOENT.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_unlink_errors() {
    let dir = c"/test_unlink_errors";
    let file = c"/test_unlink_errors/file";

    mkdir(dir).unwrap();
    let fd = raw_open(AT_FDCWD, file, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);

    // A directory is removed with AT_REMOVEDIR, a file without it.
    assert_eq!(unlink(dir), Err(SysCallError::EISDIR));
    assert_eq!(unlink(c"/"), Err(SysCallError::EISDIR));
    assert_eq!(rmdir(file), Err(SysCallError::ENOTDIR));
    assert_eq!(rmdir(dir), Err(SysCallError::ENOTEMPTY));
    // The root directory cannot be removed.
    assert_eq!(rmdir(c"/"), Err(SysCallError::EBUSY));

    unlink(file).unwrap();
    assert_eq!(unlink(file), Err(SysCallError::ENOENT));
    rmdir(dir).unwrap();
    assert_eq!(rmdir(dir), Err(SysCallError::ENOENT));
}

/// Checks that unlinkat() resolves a relative path from the directory
/// descriptor, and that it accepts only AT_REMOVEDIR.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_unlink_at() {
    let dir = c"/test_unlink_at";
    mkdir(dir).unwrap();
    mkdir(c"/test_unlink_at/sub").unwrap();
    let dirfd = raw_open(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY);
    assert!(dirfd >= 0);
    let dirfd_arg = dirfd as u64;

    // A file is removed from the directory the descriptor refers to.
    let fd = raw_open(dirfd as i32, c"file", O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);
    let ret = sys3(SysNo::Unlinkat, dirfd_arg, c"file".as_ptr() as u64, 0);
    assert_eq!(ret, Ok(0));
    let fd = raw_open(AT_FDCWD, c"/test_unlink_at/file", O_RDONLY);
    assert_eq!(fd, err(SysCallError::ENOENT));

    // Only AT_REMOVEDIR is a valid flag.
    let ret = sys3(SysNo::Unlinkat, dirfd_arg, c"sub".as_ptr() as u64, 1);
    assert_eq!(ret, Err(SysCallError::EINVAL));
    let ret = sys3(SysNo::Unlinkat, dirfd_arg, c"sub".as_ptr() as u64, 0);
    assert_eq!(ret, Err(SysCallError::EISDIR));
    let subfd = raw_open(dirfd as i32, c"sub", O_RDONLY | O_DIRECTORY);
    assert!(subfd >= 0);
    let remove = u64::from(AT_REMOVEDIR);
    let ret = sys3(SysNo::Unlinkat, dirfd_arg, c"sub".as_ptr() as u64, remove);
    assert_eq!(ret, Ok(0));

    // Nothing can be created in a removed directory, even through a
    // descriptor that is still open.
    let ret = sys3(SysNo::Mkdirat, subfd as u64, c"new".as_ptr() as u64, 0);
    assert_eq!(ret, Err(SysCallError::ENOENT));
    let fd = raw_open(subfd as i32, c"new", O_RDWR | O_CREAT);
    assert_eq!(fd, err(SysCallError::ENOENT));
    raw_close(subfd);

    // A descriptor that is not open.
    let ret = sys3(SysNo::Unlinkat, 1000, c"sub".as_ptr() as u64, 0);
    assert_eq!(ret, Err(SysCallError::EBADF));

    raw_close(dirfd);
    rmdir(dir).unwrap();
}

/// Creates the file `name` in the directory `dir`, which must exist.
fn create_file(path: &CStr) {
    let fd = raw_open(AT_FDCWD, path, O_RDWR | O_CREAT | O_EXCL);
    assert!(fd >= 0);
    raw_close(fd);
}

/// Checks listing a directory with readdir(): the entries come with their
/// type in batches of any size, the end is reported with 0 entries, and a
/// directory can be listed again after seeking to its start.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_readdir() {
    let dir = c"/test_readdir";
    mkdir(dir).unwrap();
    create_file(c"/test_readdir/a");
    create_file(c"/test_readdir/b");
    mkdir(c"/test_readdir/sub").unwrap();

    let handle = opendir(dir).unwrap();
    for round in 0..2 {
        // The batches of two entries leave an entry for the next call.
        let mut seen = [false; 3];
        let mut entries = [DirEnt::default(); 2];
        let mut batches = 0;
        loop {
            let n = readdir(&handle, &mut entries).unwrap();
            if n == 0 {
                break;
            }
            batches += 1;
            for entry in &entries[..n] {
                let name = CStr::from_bytes_until_nul(&entry.file_name).unwrap();
                let (index, file_type) = match name.to_bytes() {
                    b"a" => (0, FileType::File),
                    b"b" => (1, FileType::File),
                    b"sub" => (2, FileType::Directory),
                    other => panic!("unexpected entry {other:?} in round {round}"),
                };
                assert_eq!(entry.file_type, file_type);
                assert!(!seen[index]);
                seen[index] = true;
            }
        }
        assert_eq!(seen, [true; 3]);
        assert_eq!(batches, 2);

        // List the directory again.
        assert_eq!(seek(&handle, 0, SeekMode::Absolute), Ok(0));
    }
    // The end of a directory has no meaning.
    assert_eq!(seek(&handle, 0, SeekMode::End), Err(SysCallError::EINVAL));
    assert_eq!(seek(&handle, 0, SeekMode::Data), Err(SysCallError::EINVAL));
    assert_eq!(seek(&handle, 0, SeekMode::Hole), Err(SysCallError::EINVAL));
    drop(handle);

    unlink(c"/test_readdir/a").unwrap();
    unlink(c"/test_readdir/b").unwrap();
    rmdir(c"/test_readdir/sub").unwrap();
    rmdir(dir).unwrap();
}

/// Lists a directory from its position to its end, and returns which of the
/// names were listed.
fn listed<const N: usize>(handle: &FsObjHandle, names: [&[u8]; N]) -> [bool; N] {
    let mut seen = [false; N];
    let mut entries = [DirEnt::default(); 4];
    loop {
        let n = readdir(handle, &mut entries).unwrap();
        if n == 0 {
            return seen;
        }
        for entry in &entries[..n] {
            let name = CStr::from_bytes_until_nul(&entry.file_name).unwrap();
            for (seen, wanted) in seen.iter_mut().zip(names) {
                *seen |= name.to_bytes() == wanted;
            }
        }
    }
}

/// Checks that seeking to the start of a directory lists the entries created
/// and removed since it was opened, which rewinddir() needs.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_readdir_rewind() {
    let dir = c"/test_readdir_rewind";
    mkdir(dir).unwrap();
    create_file(c"/test_readdir_rewind/old");

    let handle = opendir(dir).unwrap();
    assert_eq!(listed(&handle, [b"old", b"new"]), [true, false]);

    create_file(c"/test_readdir_rewind/new");
    unlink(c"/test_readdir_rewind/old").unwrap();
    assert_eq!(seek(&handle, 0, SeekMode::Absolute), Ok(0));
    assert_eq!(listed(&handle, [b"old", b"new"]), [false, true]);
    drop(handle);

    unlink(c"/test_readdir_rewind/new").unwrap();
    rmdir(dir).unwrap();
}

/// Checks the records of the readdir system call, which follow Linux
/// `getdents64()`: the header, the name and the padding to 8 bytes, the type,
/// and the offset of the next entry. A buffer that does not fit a single entry
/// is EINVAL, and a file is not a directory.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_getdents_records() {
    let dir = c"/test_getdents_records";
    mkdir(dir).unwrap();
    create_file(c"/test_getdents_records/x");
    create_file(c"/test_getdents_records/y");
    mkdir(c"/test_getdents_records/d").unwrap();

    let dirfd = raw_open(AT_FDCWD, dir, O_RDONLY | O_DIRECTORY) as u64;
    let mut buf = [0u8; 256];
    let ptr = buf.as_mut_ptr() as u64;

    let ret = sys3(SysNo::Getdents64, dirfd, ptr, 8);
    assert_eq!(ret, Err(SysCallError::EINVAL));

    // Each entry has a 19 byte header and a name of one byte, which makes
    // 24 bytes with the NUL and the padding.
    let len = sys3(SysNo::Getdents64, dirfd, ptr, buf.len() as u64).unwrap() as usize;
    assert_eq!(len, 3 * 24);
    let mut pos = 0;
    let mut count = 0;
    while pos < len {
        let d_off = i64::from_le_bytes(buf[pos + 8..pos + 16].try_into().unwrap());
        let reclen = usize::from(u16::from_le_bytes(
            buf[pos + 16..pos + 18].try_into().unwrap(),
        ));
        let d_type = buf[pos + 18];
        let name = &buf[pos + 19..pos + reclen];
        let name_len = name.iter().position(|&c| c == 0).unwrap();

        assert_eq!(reclen, 24);
        assert_eq!(name_len, 1);
        assert_eq!(d_type, if name[0] == b'd' { DT_DIR } else { DT_REG });
        count += 1;
        assert_eq!(d_off, count);
        pos += reclen;
    }
    // The end of the directory.
    assert_eq!(sys3(SysNo::Getdents64, dirfd, ptr, buf.len() as u64), Ok(0));

    // Seeking to the start lists the entries again, here only one that fits.
    assert_eq!(sys3(SysNo::Lseek, dirfd, 0, 0), Ok(0));
    assert_eq!(sys3(SysNo::Getdents64, dirfd, ptr, 24), Ok(24));
    // The position is the offset of the entry that was returned.
    assert_eq!(sys3(SysNo::Lseek, dirfd, 0, 1), Ok(1));
    raw_close(dirfd as i64);

    let file = raw_open(AT_FDCWD, c"/test_getdents_records/x", O_RDONLY);
    let ret = sys3(SysNo::Getdents64, file as u64, ptr, buf.len() as u64);
    assert_eq!(ret, Err(SysCallError::ENOTDIR));
    raw_close(file);

    unlink(c"/test_getdents_records/x").unwrap();
    unlink(c"/test_getdents_records/y").unwrap();
    rmdir(c"/test_getdents_records/d").unwrap();
    rmdir(dir).unwrap();
}

/// Checks the legacy path calls that C libraries like musl use on x86-64:
/// open(), mkdir(), rmdir() and unlink() work like their `*at()` call with
/// AT_FDCWD, so relative paths are resolved from the root directory.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_legacy_path_calls() {
    let dir = c"test_legacy_path_calls";
    let file = c"test_legacy_path_calls/file";

    assert_eq!(sys3(SysNo::Mkdir, dir.as_ptr() as u64, 0, 0), Ok(0));
    let flags = u64::from(O_RDWR | O_CREAT | O_EXCL);
    let fd = sys3(SysNo::Open, file.as_ptr() as u64, flags, 0).unwrap();
    assert_eq!(raw_write(fd as i64, b"abc"), 3);
    raw_close(fd as i64);

    // The file is where openat() finds it with an absolute path.
    let fd = raw_open(AT_FDCWD, c"/test_legacy_path_calls/file", O_RDONLY);
    let mut buf = [0u8; 4];
    assert_eq!(raw_read(fd, &mut buf), 3);
    raw_close(fd);

    assert_eq!(
        sys1(SysNo::Rmdir, dir.as_ptr() as u64),
        Err(SysCallError::ENOTEMPTY)
    );
    assert_eq!(
        sys1(SysNo::Unlink, dir.as_ptr() as u64),
        Err(SysCallError::EISDIR)
    );
    assert_eq!(sys1(SysNo::Unlink, file.as_ptr() as u64), Ok(0));
    assert_eq!(sys1(SysNo::Rmdir, dir.as_ptr() as u64), Ok(0));
}

/// Checks that a path that ends with a slash refers to a directory, like on
/// Linux: a file cannot be opened or removed with it, and neither can a file
/// be created with it.
#[test]
#[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
fn test_trailing_slash() {
    let dir = c"/test_trailing_slash/";
    let file = c"/test_trailing_slash/file";

    assert_eq!(mkdir(dir), Ok(()));
    let fd = raw_open(AT_FDCWD, file, O_RDWR | O_CREAT);
    assert!(fd >= 0);
    raw_close(fd);

    let fd = raw_open(AT_FDCWD, dir, O_RDONLY);
    assert!(fd >= 0);
    raw_close(fd);
    assert_eq!(
        raw_open(AT_FDCWD, c"/test_trailing_slash/file/", O_RDONLY),
        err(SysCallError::ENOTDIR)
    );
    assert_eq!(
        raw_open(AT_FDCWD, c"/test_trailing_slash/new/", O_RDWR | O_CREAT),
        err(SysCallError::EISDIR)
    );
    assert_eq!(
        raw_open(AT_FDCWD, c"/test_trailing_slash/new", O_RDONLY),
        err(SysCallError::ENOENT)
    );

    assert_eq!(
        unlink(c"/test_trailing_slash/file/"),
        Err(SysCallError::ENOTDIR)
    );
    assert_eq!(unlink(dir), Err(SysCallError::EISDIR));
    assert_eq!(unlink(c"/test_trailing_slash/"), Err(SysCallError::EISDIR));
    assert_eq!(
        unlink(c"/test_trailing_slash/new/"),
        Err(SysCallError::ENOENT)
    );
    assert_eq!(
        rmdir(c"/test_trailing_slash/file/"),
        Err(SysCallError::ENOTDIR)
    );

    unlink(file).unwrap();
    rmdir(dir).unwrap();
}
