// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;

use super::obj::{ObjHandle, obj_add, obj_close, obj_get};
use crate::address::{Address, VirtAddr};
use crate::cpu::X86ExceptionContext;
use crate::cpu::percpu::current_task;
use crate::error::SvsmError;
use crate::fs::{
    DirEntry, Directory, FileHandle, FsError, FsObj, UserBuffer, UserIoVecBuffer, create_file_root,
    lookup_root, mkdir_root, rmdir_root, unlink_root,
};
use crate::mm::USER_MEM_END;
use crate::mm::guestmem::{UserPtr, copy_to_user};
use crate::task::terminate;
use crate::task::{ARG_MAX, TaskExitStatus};
use crate::task::{exec_current, open_exec};
use crate::types::PAGE_SIZE;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_char;
use syscall::SysCallError::*;
use syscall::*;
use zerocopy::IntoBytes;

pub fn sys_exit(exit_code: u32) -> ! {
    // Like on Linux, only the low 8 bits of the exit code are kept.
    let code = exit_code as u8;
    log::info!(
        "Terminating task {}, exit_code {code}",
        current_task().get_task_name()
    );
    terminate(Some(TaskExitStatus::Exited(code)));
}

/// Reads a NULL-terminated array of string pointers passed to `execve()`,
/// like `argv` or `envp`. A NULL array is empty.
///
/// # Arguments
///
/// * `array` - User address of the array.
/// * `budget` - Room left on the initial stack of the new program, which
///   each string uses up with its pointer and its terminating nul.
///
/// # Returns
///
/// The strings without their nul, `E2BIG` if they do not fit in `budget`.
fn user_strings(array: usize, budget: &mut usize) -> Result<Vec<Vec<u8>>, SysCallError> {
    let mut strings = Vec::new();
    if array == 0 {
        return Ok(strings);
    }

    let pointers = UserPtr::<u64>::new(VirtAddr::from(array))?;
    // The budget ends the loop, as every string uses some of it.
    loop {
        let ptr = pointers.offset(strings.len() as isize)?.read()?;
        if ptr == 0 {
            return Ok(strings);
        }
        *budget = budget
            .checked_sub(size_of::<u64>() + 1)
            .ok_or(SysCallError::E2BIG)?;
        let string = UserPtr::<c_char>::new(VirtAddr::from(ptr as usize))?
            .read_c_bytes(*budget)?
            .ok_or(SysCallError::E2BIG)?;
        *budget -= string.len();
        strings.push(string);
    }
}

pub fn sys_exec(
    file: usize,
    argv: usize,
    envp: usize,
    ctxt: &mut X86ExceptionContext,
) -> Result<u64, SysCallError> {
    let path = UserPtr::<c_char>::new(VirtAddr::from(file))?.read_c_string()?;
    // An empty path refers to nothing.
    if path.is_empty() {
        return Err(SysCallError::ENOENT);
    }

    // Open the binary before reading the arguments, so that its errors come
    // first.
    let file = open_exec(&path).map_err(|err| match err {
        // Only a regular file can be executed.
        SvsmError::FileSystem(FsError::IsDir) => SysCallError::EACCES,
        err => err.into(),
    })?;

    let mut budget = ARG_MAX;
    let mut argv = user_strings(argv, &mut budget)?;
    let envp = user_strings(envp, &mut budget)?;
    // A program gets at least one argument, empty if the caller passed none.
    if argv.is_empty() {
        argv.push(Vec::new());
    }

    // On success the context enters the new program, whose registers are
    // cleared, so the result is 0.
    exec_current(ctxt, file, path, argv, envp)?;

    Ok(0)
}

/// Handles `arch_prctl(code, addr)` for the base of the FS segment of the
/// task: `ARCH_SET_FS` sets it to `addr`, a user address, and `ARCH_GET_FS`
/// stores it at `addr`. Other codes are not supported.
pub fn sys_arch_prctl(code: usize, addr: usize) -> Result<u64, SysCallError> {
    // The code is an `int`.
    match u64::from(code as u32) {
        ARCH_SET_FS => {
            // Refuse a base in the last page of user memory or above. Compare
            // the raw address, as converting it would make a non-canonical
            // one canonical.
            if addr >= (USER_MEM_END - PAGE_SIZE).bits() {
                return Err(SysCallError::EPERM);
            }
            current_task().set_fs_base(VirtAddr::from(addr))?;
        }
        ARCH_GET_FS => {
            UserPtr::<u64>::new(VirtAddr::from(addr))?.write(current_task().fs_base())?;
        }
        _ => return Err(SysCallError::EINVAL),
    }
    Ok(0)
}

/// Handles `set_tid_address(tidptr)` and returns the id of the calling task.
///
/// Linux clears the word at `tidptr` and wakes a futex on it when the thread
/// exits, for the C library to join threads. The SVSM has no user threads, so
/// the pointer is ignored.
pub fn sys_set_tid_address(_tidptr: usize) -> Result<u64, SysCallError> {
    Ok(current_task().get_task_id().into())
}

pub fn sys_close(obj_id: u32) -> Result<u64, SysCallError> {
    obj_close(obj_id.into())?;
    Ok(0)
}

/// Reads a path passed by user mode.
fn user_path(path: usize) -> Result<String, SysCallError> {
    let path = UserPtr::<c_char>::new(VirtAddr::from(path))?.read_c_string()?;

    // Like on Linux, an empty path does not refer to anything.
    if path.is_empty() {
        return Err(ENOENT);
    }
    Ok(path)
}

/// Returns the directory a path passed to an `*at()` system call is
/// resolved from.
///
/// Absolute paths and relative paths with `AT_FDCWD` are resolved from the
/// root directory of the task, which is also its working directory. Other
/// relative paths are resolved from the directory `dirfd` refers to.
fn base_dir(dirfd: i32, path: &str) -> Result<Arc<dyn Directory>, SysCallError> {
    if path.starts_with('/') || dirfd == AT_FDCWD {
        return Ok(current_task().rootdir());
    }

    // A negative descriptor is not open.
    let id = u32::try_from(dirfd).map_err(|_| EBADF)?;
    let obj = obj_get(ObjHandle::new(id))?;
    obj.as_fs().and_then(FsObj::directory).ok_or(ENOTDIR)
}

pub fn sys_open(dirfd: i32, path: usize, flags: u32, _mode: u32) -> Result<u64, SysCallError> {
    // O_PATH descriptors are not supported.
    if flags & O_PATH != 0 {
        return Err(EINVAL);
    }
    let path = user_path(path)?;
    let base = base_dir(dirfd, &path)?;
    // The access mode 3 is for descriptors that are used for neither reading
    // nor writing, like Linux does.
    let (read, write) = match flags & O_ACCMODE {
        O_RDONLY => (true, false),
        O_WRONLY => (false, true),
        O_RDWR => (true, true),
        _ => (false, false),
    };
    let create = flags & O_CREAT != 0;

    // A directory is not created by opening it.
    if create && flags & O_DIRECTORY != 0 {
        return Err(EINVAL);
    }
    // Like on Linux, a path that ends with a slash refers to a directory.
    let dir_only = flags & O_DIRECTORY != 0 || path.ends_with('/');

    let entry = match lookup_root(base.clone(), &path) {
        // Neither can a directory be created by opening it, nor can a file
        // be named like a directory.
        Ok(_) | Err(SvsmError::FileSystem(FsError::FileNotFound)) if create && dir_only => {
            return Err(EISDIR);
        }
        Ok(_) if create && flags & O_EXCL != 0 => return Err(EEXIST),
        Ok(entry) => entry,
        Err(SvsmError::FileSystem(FsError::FileNotFound)) if create => {
            match create_file_root(base.clone(), &path) {
                Ok(file) => DirEntry::File(file),
                // Another task created the file after the lookup, which
                // O_CREAT without O_EXCL does not mind.
                Err(SvsmError::FileSystem(FsError::FileExists)) if flags & O_EXCL == 0 => {
                    lookup_root(base, &path)?
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(err) => return Err(err.into()),
    };

    let obj = match entry {
        DirEntry::Directory(_) if !read || write || create || flags & O_TRUNC != 0 => {
            return Err(EISDIR);
        }
        DirEntry::Directory(dir) => FsObj::new_dir(&dir),
        DirEntry::File(_) if dir_only => return Err(ENOTDIR),
        DirEntry::File(file) => {
            // Get write access before truncating, so that the binary of a
            // running program is not truncated.
            let fh = FileHandle::new(&file, read, write)?;
            // O_TRUNC truncates the file even if it is opened for reading
            // only, with write access for the truncation.
            if flags & O_TRUNC != 0 {
                let _writer = if write {
                    None
                } else {
                    Some(FileHandle::new(&file, false, true)?)
                };
                file.truncate(0)?;
            }
            if flags & O_APPEND != 0 {
                FsObj::new_file(fh.with_append())
            } else {
                FsObj::new_file(fh)
            }
        }
    };

    let id = obj_add(Arc::new(obj))?;

    Ok(u32::from(id).into())
}

pub fn sys_read(obj_id: u32, user_addr: usize, bytes: usize) -> Result<u64, SysCallError> {
    let fs_obj = obj_get(obj_id.into())?;
    let fs_obj = fs_obj.as_fs().ok_or(EOPNOTSUPP)?;

    let mut buffer = UserBuffer::new(VirtAddr::from(user_addr), bytes);

    fs_obj
        .read_buffer(&mut buffer)
        .map(|b| b as u64)
        .map_err(SysCallError::from)
}

pub fn sys_write(obj_id: u32, user_addr: usize, bytes: usize) -> Result<u64, SysCallError> {
    let fs_obj = obj_get(obj_id.into())?;
    let fs_obj = fs_obj.as_fs().ok_or(EOPNOTSUPP)?;

    let buffer = UserBuffer::new(VirtAddr::from(user_addr), bytes);

    fs_obj
        .write_buffer(&buffer)
        .map(|b| b as u64)
        .map_err(|err| match err {
            // Like on Linux, a directory is not open for writing.
            SvsmError::FileSystem(FsError::IsDir) => EBADF,
            err => SysCallError::from(err),
        })
}

/// Most bytes one write transfers: the largest page-aligned length that fits
/// a signed 32-bit value.
const MAX_RW_COUNT: usize = (1 << 31) - PAGE_SIZE;

/// Handles `writev(fd, iov, iovcnt)`: writes the `iovcnt` buffers described
/// at `iov` one after the other, as one write, and returns the number of
/// bytes written.
///
/// The total is capped at `MAX_RW_COUNT`.
pub fn sys_writev(obj_id: u32, iov: usize, iovcnt: usize) -> Result<u64, SysCallError> {
    let fs_obj = obj_get(obj_id.into())?;
    let fs_obj = fs_obj.as_fs().ok_or(EOPNOTSUPP)?;

    // A directory is not open for writing.
    let write_err = |err| match err {
        SvsmError::FileSystem(FsError::IsDir) => EBADF,
        err => SysCallError::from(err),
    };
    fs_obj.check_write().map_err(write_err)?;
    if iovcnt > UIO_MAXIOV {
        return Err(EINVAL);
    }
    if iovcnt == 0 {
        return Ok(0);
    }

    // Copy the descriptions
    let mut iovs = vec![IoVec::default(); iovcnt];
    UserPtr::<[IoVec]>::new(VirtAddr::from(iov), iovcnt)?.read_to_slice(&mut iovs)?;

    let mut total = 0;
    let mut segments = Vec::with_capacity(iovcnt);
    for v in &iovs {
        // A length is a signed value on Linux.
        if i64::try_from(v.iov_len).is_err() {
            return Err(EINVAL);
        }
        // VirtAddr::from() would make a non-canonical address canonical.
        let addr = VirtAddr::from(v.iov_base);
        if u64::from(addr) != v.iov_base {
            return Err(SysCallError::EFAULT);
        }
        // The buffers after the cap are shortened.
        let len = (v.iov_len as usize).min(MAX_RW_COUNT - total);
        total += len;
        segments.push((addr, len));
    }
    let buffer = UserIoVecBuffer::new(segments)?;

    fs_obj
        .write_buffer(&buffer)
        .map(|b| b as u64)
        .map_err(write_err)
}

pub fn sys_seek(obj_id: u32, offset: i64, whence: u32) -> Result<u64, SysCallError> {
    let fs_obj = obj_get(obj_id.into())?;
    let fs_obj = fs_obj.as_fs().ok_or(EOPNOTSUPP)?;
    let mode =
        SeekMode::try_from(whence as usize).map_err(|_| SvsmError::FileSystem(FsError::inval()))?;

    let pos = fs_obj.seek(mode, offset)?;

    Ok(pos as u64)
}

pub fn sys_truncate(obj_id: u32, length: i64) -> Result<u64, SysCallError> {
    // Like on Linux, the length cannot be negative.
    if length < 0 {
        return Err(EINVAL);
    }
    let length = length as usize;

    let fs_obj = obj_get(obj_id.into())?;
    let fs_obj = fs_obj.as_fs().ok_or(EOPNOTSUPP)?;

    // Linux reports a descriptor that is not open for writing, or is not a
    // regular file, as EINVAL.
    fs_obj.truncate(length).map_err(|e| match e {
        SvsmError::FileSystem(FsError::ReadOnly | FsError::NotSupported | FsError::IsDir) => EINVAL,
        e => SysCallError::from(e),
    })?;

    Ok(0)
}

pub fn sys_unlink(dirfd: i32, path: usize, flags: u32) -> Result<u64, SysCallError> {
    // AT_REMOVEDIR is the only flag there is.
    if flags & !AT_REMOVEDIR != 0 {
        return Err(EINVAL);
    }
    let path = user_path(path)?;
    let base = base_dir(dirfd, &path)?;

    if flags & AT_REMOVEDIR != 0 {
        rmdir_root(base, &path)?;
    } else {
        // Like on Linux, a path that ends with a slash refers to a directory,
        // so nothing is removed with it: a directory is EISDIR and a file
        // ENOTDIR.
        if path.ends_with('/') {
            return Err(match lookup_root(base, &path)? {
                DirEntry::File(_) => ENOTDIR,
                DirEntry::Directory(_) => EISDIR,
            });
        }
        unlink_root(base, &path)?;
    }

    Ok(0)
}

pub fn sys_readdir(obj_id: u32, dirp: usize, count: u32) -> Result<u64, SysCallError> {
    let obj = obj_get(obj_id.into())?;
    let fs_obj = obj.as_fs().ok_or(ENOTDIR)?;
    let dir = fs_obj.directory().ok_or(ENOTDIR)?;
    let buf = VirtAddr::from(dirp);
    let count = count as usize;

    // The position stays locked while the entries are copied, so that
    // listings through the same descriptor do not return the same entries.
    fs_obj.with_dir_listing(|listing| {
        let mut pos = listing.next;
        let mut written = 0;
        loop {
            let Some(name) = listing.list.get(pos) else {
                break;
            };
            let entry = match dir.lookup_entry(name) {
                Ok(entry) => entry,
                // The entry was removed since the directory was listed.
                Err(SvsmError::FileSystem(FsError::FileNotFound)) => {
                    pos += 1;
                    continue;
                }
                // Report the entries that were written before, and fail the
                // next call, which starts at this entry.
                Err(_) if written > 0 => break,
                Err(err) => return Err(err.into()),
            };

            let reclen = Dirent64Header::reclen(name.len());
            // A name is shorter than PATH_MAX, so the record fits.
            let d_reclen = u16::try_from(reclen).expect("directory record too long");
            if reclen > count - written {
                // Like Linux, fail if not even a single entry fits.
                if written == 0 {
                    return Err(EINVAL);
                }
                break;
            }

            // The SVSM file system has no inode numbers, so report the position
            // of the entry, which is never 0 like a deleted entry. The offset is
            // the position of the next entry, as lseek() uses it for
            // directories.
            let header = Dirent64Header {
                d_ino: pos as u64 + 1,
                d_off: pos as i64 + 1,
                d_reclen,
                d_type: if entry.is_dir() { DT_DIR } else { DT_REG },
            };
            let name_start = header.as_bytes().len();
            let mut record = vec![0u8; reclen];
            record[..name_start].copy_from_slice(header.as_bytes());
            record[name_start..name_start + name.len()].copy_from_slice(name.as_bytes());
            match copy_to_user(&record, buf + written) {
                Ok(()) => {}
                // Like Linux, report the entries that were written before.
                Err(_) if written > 0 => break,
                Err(err) => return Err(err.into()),
            }

            written += reclen;
            pos += 1;
        }

        listing.next = pos;

        Ok(written as u64)
    })?
}

pub fn sys_mkdir(dirfd: i32, path: usize, _mode: u32) -> Result<u64, SysCallError> {
    let path = user_path(path)?;
    let base = base_dir(dirfd, &path)?;

    mkdir_root(base, &path)?;

    Ok(0)
}
