// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::fmt::Debug;
use core::sync::atomic::{AtomicIsize, Ordering};

use crate::error::SvsmError;
use crate::fs::Buffer;
use crate::mm::PageRef;
use packit::PackItError;

pub type FileName = String;
pub type FileNameRef<'a> = &'a str;

/// The longest name of a file or directory, in bytes
pub const NAME_MAX: usize = syscall::F_NAME_SIZE - 1;

/// Represents the type of error occurred
/// while doing SVSM filesystem operations.
#[derive(Copy, Clone, Debug, Default)]
pub enum FsError {
    #[default]
    Inval,
    FileExists,
    FileNotFound,
    NotSupported,
    NameTooLong,
    FileTooBig,
    BadHandle,
    ReadOnly,
    WriteOnly,
    Busy,
    NotEmpty,
    IsFile,
    IsDir,
    /// The offset is not inside the file.
    OutOfRange,
    /// The file is open for writing and executed at the same time.
    TextBusy,
    PackIt(PackItError),
}

impl From<FsError> for SvsmError {
    fn from(e: FsError) -> Self {
        Self::FileSystem(e)
    }
}

impl From<PackItError> for FsError {
    fn from(e: PackItError) -> Self {
        Self::PackIt(e)
    }
}

impl From<PackItError> for SvsmError {
    fn from(e: PackItError) -> Self {
        Self::from(FsError::from(e))
    }
}

/// Used to define methods of [`FsError`].
macro_rules! impl_fs_err {
    ($name:ident, $v:ident) => {
        pub fn $name() -> Self {
            Self::$v
        }
    };
}

impl FsError {
    impl_fs_err!(inval, Inval);
    impl_fs_err!(file_exists, FileExists);
    impl_fs_err!(file_not_found, FileNotFound);
    impl_fs_err!(not_supported, NotSupported);
    impl_fs_err!(name_too_long, NameTooLong);
    impl_fs_err!(file_too_big, FileTooBig);
    impl_fs_err!(bad_handle, BadHandle);
    impl_fs_err!(read_only, ReadOnly);
    impl_fs_err!(write_only, WriteOnly);
    impl_fs_err!(busy, Busy);
    impl_fs_err!(not_empty, NotEmpty);
    impl_fs_err!(is_dir, IsDir);
    impl_fs_err!(is_file, IsFile);
    impl_fs_err!(out_of_range, OutOfRange);
    impl_fs_err!(text_busy, TextBusy);
}

/// Counts the writers of a file and the programs running from it, which
/// exclude each other, like `i_writecount` of a Linux inode: a positive value
/// counts writers, a negative value counts running programs.
#[derive(Debug, Default)]
pub struct WriteAccess(AtomicIsize);

impl WriteAccess {
    /// Adds a writer, until [`WriteAccess::put()`].
    ///
    /// # Returns
    ///
    /// [`FsError::TextBusy`] if a program runs from the file.
    pub fn get(&self) -> Result<(), SvsmError> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n >= 0).then(|| n.checked_add(1)).flatten()
            })
            .map(|_| ())
            .map_err(|_| SvsmError::FileSystem(FsError::text_busy()))
    }

    /// Removes a writer added by [`WriteAccess::get()`].
    pub fn put(&self) {
        let old = self.0.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(old > 0);
    }

    /// Adds a program running from the file, until [`WriteAccess::allow()`].
    ///
    /// # Returns
    ///
    /// [`FsError::TextBusy`] if the file is open for writing.
    pub fn deny(&self) -> Result<(), SvsmError> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n <= 0).then(|| n.checked_sub(1)).flatten()
            })
            .map(|_| ())
            .map_err(|_| SvsmError::FileSystem(FsError::text_busy()))
    }

    /// Removes a program added by [`WriteAccess::deny()`].
    pub fn allow(&self) {
        let old = self.0.fetch_add(1, Ordering::AcqRel);
        debug_assert!(old < 0);
    }
}

/// Represents file operations
pub trait File: Debug + Send + Sync {
    /// Used to read contents of a file
    ///
    /// # Arguments
    ///
    /// - `buf`: buffer to read the file contents into.
    /// - `offset`: file offset to read from.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes read if successful, or an [`SvsmError`] if there was a problem
    /// during the read operation.
    fn read(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError>;

    /// Read contents of a file into a [`Buffer`]
    ///
    /// # Arguments
    ///
    /// - `buf`: [`Buffer`] to store the file contents into.
    /// - `offset`: file offset to read from.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes read if successful, or an [`SvsmError`] if there was a problem
    /// during the read operation.
    fn read_buffer(&self, _buf: &mut dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    /// Used to write contents to a file
    ///
    /// # Arguments
    ///
    /// - `buf`: buffer which holds the contents to be written to the file.
    /// - `offset`: file offset to write to.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes written if successful, or an [`SvsmError`] if there was a problem
    /// during the write operation.
    fn write(&self, buf: &[u8], offset: usize) -> Result<usize, SvsmError>;

    /// Write to file from a [`Buffer`]
    ///
    /// # Arguments:
    ///
    /// - `buffer`: Instance of [`Buffer`] to write data from.
    /// - `offset`: File offset to write to.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes written if successful, or an [`SvsmError`] if there was a problem
    /// during the write operation.
    fn write_buffer(&self, _buffer: &dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    /// Used to append the contents of a slice to the end of the file, like
    /// [`File::append_buffer()`].
    ///
    /// # Arguments
    ///
    /// - `buf`: buffer which holds the contents to be written.
    ///
    /// # Returns
    ///
    /// [`Result<(usize, usize), SvsmError>`]: A [`Result`] containing the
    /// offset the data was written at and the number of bytes written if
    /// successful, or an [`SvsmError`] if the write failed.
    fn append(&self, _buf: &[u8]) -> Result<(usize, usize), SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    /// Used to append the contents of a buffer to the end of the file.
    ///
    /// Finding the end and writing must be one step, so that appends from
    /// several handles do not overwrite each other. A file system that cannot
    /// do that keeps this default, which does not support appending.
    ///
    /// # Arguments
    ///
    /// - `buffer`: buffer which holds the contents to be written.
    ///
    /// # Returns
    ///
    /// [`Result<(usize, usize), SvsmError>`]: A [`Result`] containing the
    /// offset the data was written at and the number of bytes written if
    /// successful, or an [`SvsmError`] if the write failed.
    fn append_buffer(&self, _buffer: &dyn Buffer) -> Result<(usize, usize), SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    /// Used to truncate the file to the specified size.
    ///
    ///  # Arguments
    ///
    ///  - `size`: specifies the size in bytes to which the file
    ///    is to be truncated.
    ///
    ///  # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the size of the
    /// file after truncation if successful, or an [`SvsmError`] if there was
    /// a problem during the truncate operation.
    fn truncate(&self, size: usize) -> Result<usize, SvsmError>;

    /// Used to get the size of the file.
    ///
    /// # Returns
    ///
    /// size of the file in bytes.
    fn size(&self) -> usize;

    /// Get reference to backing pages of the file
    ///
    /// # Arguments
    ///
    /// - `offset`: offset to the requested page in bytes
    ///
    /// # Returns
    ///
    /// [`Option<PageRef>`]: An [`Option`] with the requested page reference.
    /// `None` if the offset is not backed by a page.
    fn mapping(&self, _offset: usize) -> Option<PageRef> {
        None
    }

    /// Returns the writer and program count of the file, or [`None`] if the
    /// file cannot be executed.
    fn write_access(&self) -> Option<&WriteAccess> {
        None
    }
}

/// Represents directory operations
pub trait Directory: Debug + Send + Sync {
    /// Used to get the list of entries in the directory.
    ///
    /// # Returns
    ///
    /// A [`Vec<FileName>`] containing all the entries in the directory.
    fn list(&self) -> Vec<FileName>;

    /// Prepare the directory for removal.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` if the directory is ready for removal, an `SvsmError`
    /// value otherwise.
    fn prepare_remove(&self) -> Result<(), SvsmError>;

    /// Used to lookup for an entry in the directory.
    ///
    /// # Arguments
    ///
    /// - `name`: name of the entry to be looked up in the directory.
    ///
    /// # Returns
    ///
    /// [`Result<DirEntry, SvsmError>`]: A [`Result`] containing the [`DirEntry`]
    /// corresponding to the entry being looked up in the directory if present, or
    /// an [`SvsmError`] if not present.
    fn lookup_entry(&self, name: FileNameRef<'_>) -> Result<DirEntry, SvsmError>;

    /// Used to create a new file in the directory.
    ///
    /// # Arguments
    ///
    /// - `name`: name of the file to be created.
    ///
    /// # Returns
    ///
    /// [`Result<DirEntry, SvsmError>`]: A [`Result`] containing the [`DirEntry`]
    /// of the new file created on success, or an [`SvsmError`] on failure
    fn create_file(&self, name: FileName) -> Result<Arc<dyn File>, SvsmError>;

    /// Used to create a subdirectory in the directory.
    ///
    /// # Arguments
    ///
    /// - `name`: name of the subdirectory to be created.
    ///
    /// # Returns
    ///
    /// [`Result<DirEntry, SvsmError>`]: A [`Result`] containing the [`DirEntry`]
    /// of the subdirectory created on success, or an [`SvsmError`] on failure
    fn create_directory(&self, name: FileName) -> Result<Arc<dyn Directory>, SvsmError>;

    /// Used to remove an entry from the directory.
    ///
    /// # Arguments
    ///
    /// - `name`: name of the entry to be removed from the directory.
    ///
    /// # Returns
    ///
    /// [`Result<(), SvsmError>`]: A [`Result`] containing the empty
    /// value on success, or an [`SvsmError`] on failure
    fn unlink(&self, name: FileNameRef<'_>) -> Result<(), SvsmError>;
}

/// Represents a directory entry which could
/// either be a file or a subdirectory.
#[derive(Debug)]
pub enum DirEntry {
    File(Arc<dyn File>),
    Directory(Arc<dyn Directory>),
}

impl DirEntry {
    /// Used to check if a [`DirEntry`] variable is a file.
    ///
    /// # Returns
    ///
    /// ['true'] if [`DirEntry`] is a file, ['false'] otherwise.
    pub fn is_file(&self) -> bool {
        matches!(self, Self::File(_))
    }

    /// Used to check if a [`DirEntry`] variable is a directory.
    ///
    /// # Returns
    ///
    /// ['true'] if [`DirEntry`] is a directory, ['false'] otherwise.
    pub fn is_dir(&self) -> bool {
        matches!(self, Self::Directory(_))
    }
}

impl Clone for DirEntry {
    fn clone(&self) -> Self {
        match self {
            DirEntry::File(f) => DirEntry::File(f.clone()),
            DirEntry::Directory(d) => DirEntry::Directory(d.clone()),
        }
    }
}

/// Directory entries including their names.
#[derive(Debug)]
pub struct DirectoryEntry {
    pub name: FileName,
    pub entry: DirEntry,
}

impl DirectoryEntry {
    /// Create a new [`DirectoryEntry`] instance.
    ///
    /// # Arguments
    ///
    /// - `name`: name for the entry to be created.
    /// - `entry`: [`DirEntry`] containing the file or directory details.
    ///
    /// # Returns
    ///
    /// A new [`DirectoryEntry`] instance.
    pub fn new(name: FileName, entry: DirEntry) -> Self {
        DirectoryEntry { name, entry }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn is_text_busy(res: Result<(), SvsmError>) -> bool {
        matches!(res, Err(SvsmError::FileSystem(FsError::TextBusy)))
    }

    #[test]
    fn test_write_access() {
        let access = WriteAccess::default();

        // Writers keep programs from running from the file.
        access.get().unwrap();
        access.get().unwrap();
        assert!(is_text_busy(access.deny()));
        access.put();
        assert!(is_text_busy(access.deny()));
        access.put();

        // Programs running from the file keep writers out.
        access.deny().unwrap();
        access.deny().unwrap();
        assert!(is_text_busy(access.get()));
        access.allow();
        assert!(is_text_busy(access.get()));
        access.allow();

        access.get().unwrap();
        access.put();
    }
}
