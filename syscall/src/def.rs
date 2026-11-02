// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use bitflags::bitflags;
use core::mem::size_of;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

// Flags of the open system call. They have the values of the Linux `O_*` flags
// on x86-64. Linux ignores the flags it does not know, and so does the SVSM.

/// Mask of the access mode in the flags
pub const O_ACCMODE: u32 = 0o3;
/// Open for reading only
pub const O_RDONLY: u32 = 0o0;
/// Open for writing only
pub const O_WRONLY: u32 = 0o1;
/// Open for reading and writing
pub const O_RDWR: u32 = 0o2;
/// Create the file if it does not exist
pub const O_CREAT: u32 = 0o100;
/// With `O_CREAT`, fail if the file exists
pub const O_EXCL: u32 = 0o200;
/// Truncate the file to zero
pub const O_TRUNC: u32 = 0o1000;
/// Every write goes to the end of the file
pub const O_APPEND: u32 = 0o2000;
/// Fail if the path is not a directory
pub const O_DIRECTORY: u32 = 0o200000;
/// Get a descriptor that only refers to the path, which the SVSM does not
/// support
pub const O_PATH: u32 = 0o10000000;

/// Flag of the unlink system call to remove a directory
pub const AT_REMOVEDIR: u32 = 0x200;

/// Directory descriptor of the `*at()` system calls that stands for the
/// working directory of the task, which is its root directory
pub const AT_FDCWD: i32 = -100;

///Maximum length of path name including null character in bytes
pub const PATH_MAX: usize = 4096;

/// Maximum length of file name in bytes
pub const F_NAME_SIZE: usize = 256;

/// File descriptor of the standard input of a task, which is empty
pub const STDIN_FILENO: u32 = 0;

/// File descriptor of the standard output of a task, which is the log
pub const STDOUT_FILENO: u32 = 1;

/// File descriptor of the standard error of a task, which is the log
pub const STDERR_FILENO: u32 = 2;

//
// Types of the entries of the auxiliary vector, which the kernel puts on the
// initial stack of a task after the environment.
//
/// End of the vector
pub const AT_NULL: u64 = 0;
/// Address of the program headers of the program
pub const AT_PHDR: u64 = 3;
/// Size of a program header
pub const AT_PHENT: u64 = 4;
/// Number of program headers
pub const AT_PHNUM: u64 = 5;
/// Size of a page
pub const AT_PAGESZ: u64 = 6;
/// Entry point of the program
pub const AT_ENTRY: u64 = 9;
/// Real user id
pub const AT_UID: u64 = 11;
/// Effective user id
pub const AT_EUID: u64 = 12;
/// Real group id
pub const AT_GID: u64 = 13;
/// Effective group id
pub const AT_EGID: u64 = 14;
/// Whether the program runs with more privileges than its caller
pub const AT_SECURE: u64 = 23;
/// Address of 16 random bytes
pub const AT_RANDOM: u64 = 25;
/// Address of the path name of the program
pub const AT_EXECFN: u64 = 31;

/// Maximum number of buffers of a vectored read or write
pub const UIO_MAXIOV: usize = 1024;

/// A buffer of `writev()`, which works like Linux `struct iovec`
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct IoVec {
    /// Start of the buffer
    pub iov_base: u64,
    /// Length of the buffer in bytes
    pub iov_len: u64,
}

/// Code of `arch_prctl()` that sets the base of the FS segment, which holds
/// the thread-local storage of a Linux program
pub const ARCH_SET_FS: u64 = 0x1002;

/// Code of `arch_prctl()` that reads the base of the FS segment
pub const ARCH_GET_FS: u64 = 0x1003;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntoBytes)]
pub enum FileType {
    File,
    Directory,
}

//
// Mode flags for Open system call
//
bitflags! {
    #[derive(Debug, Copy, Clone, Default)]
    pub struct FileModes: usize {
        /// Open file for reading
        const READ = 1 << 0;
        /// Open file for writing
        const WRITE = 1 << 1;
        /// Every write goes to the end of the file
        const APPEND = 1 << 2;
        /// Truncate file to zero
        const TRUNC = 1 << 3;
    }
}

//
// File flags for Open system call
//
bitflags! {
    #[derive(Debug, Copy, Clone, Default)]
    pub struct FileFlags: usize {
        /// Create file if it does not exist
        const CREATE = 1 << 0;
    }
}

//
// Modes for Seek system call
//
#[derive(Debug)]
pub enum SeekMode {
    /// Absolute file position
    Absolute = 0,
    /// Relative file position
    Relative = 1,
    /// File position relative to EOF
    End = 2,
    /// Next position with data at or after the offset
    Data = 3,
    /// Next hole at or after the offset
    Hole = 4,
}

impl From<SeekMode> for usize {
    fn from(mode: SeekMode) -> Self {
        mode as Self
    }
}

impl TryFrom<usize> for SeekMode {
    type Error = ();

    fn try_from(value: usize) -> Result<Self, Self::Error> {
        if value == SeekMode::Absolute.into() {
            Ok(SeekMode::Absolute)
        } else if value == SeekMode::Relative.into() {
            Ok(SeekMode::Relative)
        } else if value == SeekMode::End.into() {
            Ok(SeekMode::End)
        } else if value == SeekMode::Data.into() {
            Ok(SeekMode::Data)
        } else if value == SeekMode::Hole.into() {
            Ok(SeekMode::Hole)
        } else {
            Err(())
        }
    }
}

/// Type of a directory entry returned by the readdir system call, for a
/// directory.
pub const DT_DIR: u8 = 4;
/// Type of a directory entry returned by the readdir system call, for a
/// regular file.
pub const DT_REG: u8 = 8;

/// Fixed-size header of a directory entry returned by the readdir system
/// call, which works like Linux `getdents64()`. The NUL-terminated entry name
/// directly follows the header, and the entry is padded so that the next
/// entry is aligned to 8 bytes.
///
/// This mirrors `struct linux_dirent64`, whose name is a flexible array
/// member starting right after `d_type`. The structure is packed so that its
/// size equals the offset of the name.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct Dirent64Header {
    /// Inode number of the entry
    pub d_ino: u64,
    /// Opaque position of the next entry in the directory
    pub d_off: i64,
    /// Total size of this entry, including the name and padding
    pub d_reclen: u16,
    /// Type of the entry, one of the `DT_*` values
    pub d_type: u8,
}

impl Dirent64Header {
    /// Alignment of directory entries in the buffer.
    pub const ALIGN: usize = 8;

    /// Returns the record length of an entry with a name of `name_len`
    /// bytes, excluding the terminating NUL.
    pub const fn reclen(name_len: usize) -> usize {
        (size_of::<Self>() + name_len + 1).next_multiple_of(Self::ALIGN)
    }
}

/// A directory entry, as returned by the user space `readdir()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, IntoBytes)]
pub struct DirEnt {
    /// Entry name
    pub file_name: [u8; F_NAME_SIZE],
    /// Entry type
    pub file_type: FileType,
}

impl Default for DirEnt {
    fn default() -> Self {
        DirEnt {
            file_name: [b'\0'; F_NAME_SIZE],
            file_type: FileType::File,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dirent64_reclen() {
        // 19-byte header, name, NUL, padded to 8 bytes.
        assert_eq!(size_of::<Dirent64Header>(), 19);
        assert_eq!(Dirent64Header::reclen(0), 24);
        assert_eq!(Dirent64Header::reclen(4), 24);
        assert_eq!(Dirent64Header::reclen(5), 32);
        assert_eq!(Dirent64Header::reclen(255), 280);
    }
}

bitflags! {
    #[derive(Clone, Copy, Debug)]
    pub struct GlobalFeatureFlags: u64 {
        const _ = 0x7; // Define bits used for platform type since
                       // multi-bit flags should be avoided
    }
}

impl GlobalFeatureFlags {
    pub const PLATFORM_TYPE_NATIVE: u64 = 0;
    pub const PLATFORM_TYPE_SNP: u64 = 1;
    pub const PLATFORM_TYPE_TDP: u64 = 2;

    pub fn is_snp(&self) -> bool {
        (self.bits() & 0x7) == Self::PLATFORM_TYPE_SNP
    }

    pub fn is_tdp(&self) -> bool {
        (self.bits() & 0x7) == Self::PLATFORM_TYPE_TDP
    }
}

impl From<u64> for GlobalFeatureFlags {
    fn from(flags: u64) -> Self {
        GlobalFeatureFlags::from_bits_truncate(flags)
    }
}

impl From<GlobalFeatureFlags> for u64 {
    fn from(flags: GlobalFeatureFlags) -> Self {
        flags.bits() & GlobalFeatureFlags::all().bits()
    }
}
