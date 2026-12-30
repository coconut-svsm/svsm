// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2024 Intel Corporation.
//
// Author: Peter Fang <peter.fang@intel.com>

extern crate alloc;

use super::filesystem::seek_target;
use super::{Buffer, Directory, FileHandle, FileName, FsError};
use crate::error::SvsmError;
use crate::locking::SpinLock;
use crate::syscall::Obj;
use alloc::sync::Arc;
use alloc::vec::Vec;
use syscall::SeekMode;

/// The entries of a directory object and the position of the entry that is
/// listed next. The position is an index into the entries, so both are
/// under one lock.
#[derive(Debug)]
pub struct DirListing {
    /// The names of the entries, listed when the object is created and when
    /// the position goes back to the start
    pub list: Vec<FileName>,
    /// The position of the entry that is listed next
    pub next: usize,
}

#[derive(Debug)]
struct DirectoryHandle {
    dir: Arc<dyn Directory>,
    listing: SpinLock<DirListing>,
}

impl DirectoryHandle {
    fn new(dir: &Arc<dyn Directory>) -> Self {
        DirectoryHandle {
            dir: dir.clone(),
            listing: SpinLock::new(DirListing {
                list: dir.list(),
                next: 0,
            }),
        }
    }
}

#[derive(Debug)]
enum FsObjEntry {
    File(FileHandle),
    Directory(DirectoryHandle),
}

#[derive(Debug)]
pub struct FsObj {
    entry: FsObjEntry,
}

impl FsObj {
    pub fn new_dir(dir: &Arc<dyn Directory>) -> Self {
        FsObj {
            entry: FsObjEntry::Directory(DirectoryHandle::new(dir)),
        }
    }

    pub fn new_file(file_handle: FileHandle) -> Self {
        Self {
            entry: FsObjEntry::File(file_handle),
        }
    }

    pub fn read_buffer(&self, buffer: &mut dyn Buffer) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::FileSystem(FsError::is_dir()));
        };

        fh.read_buffer(buffer)
    }

    /// Checks that the object can be written, before the data to write is
    /// looked at.
    ///
    /// # Returns
    ///
    /// [`FsError::ReadOnly`] for a file that is not open for writing.
    pub fn check_write(&self) -> Result<(), SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::FileSystem(FsError::is_dir()));
        };

        fh.check_write()
    }

    pub fn write_buffer(&self, buffer: &dyn Buffer) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::FileSystem(FsError::is_dir()));
        };

        fh.write_buffer(buffer)
    }

    /// Changes the file offset like the Linux lseek() and returns it.
    ///
    /// The offset of a directory is the position of the next entry. It can be
    /// set to the start of the directory or relative to the current
    /// position, also after the last entry, where no entries are listed.
    /// Going back to the start lists the entries again, so that the entries
    /// created and removed since are seen, which `rewinddir()` needs.
    pub fn seek(&self, mode: SeekMode, offset: i64) -> Result<usize, SvsmError> {
        match &self.entry {
            FsObjEntry::File(fh) => fh.seek(mode, offset),
            FsObjEntry::Directory(dh) => {
                let mut listing = dh.listing.lock();
                let base = match mode {
                    SeekMode::Absolute => 0,
                    SeekMode::Relative => listing.next,
                    // The end, data and holes of a directory have no meaning.
                    SeekMode::End | SeekMode::Data | SeekMode::Hole => {
                        return Err(SvsmError::FileSystem(FsError::inval()));
                    }
                };
                let pos = seek_target(base, offset)?;
                if pos == 0 {
                    listing.list = dh.dir.list();
                }
                listing.next = pos;
                Ok(pos)
            }
        }
    }

    pub fn truncate(&self, length: usize) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::FileSystem(FsError::is_dir()));
        };

        fh.truncate(length)
    }

    /// Returns the directory this object refers to.
    ///
    /// # Returns
    ///
    /// The directory, or `None` if this object refers to a file.
    pub fn directory(&self) -> Option<Arc<dyn Directory>> {
        match &self.entry {
            FsObjEntry::Directory(dh) => Some(dh.dir.clone()),
            FsObjEntry::File(_) => None,
        }
    }

    /// Runs `f` with the listing of the directory: its entries and the
    /// position of the entry that is listed next. The listing is locked while
    /// `f` runs, so that listings and seeks through the same object from
    /// several threads do not interleave.
    ///
    /// # Arguments
    ///
    /// * `f` - The function that reads the entries and updates the position.
    ///
    /// # Returns
    ///
    /// The result of `f` on success, `Err(SvsmError::NotSupported)` if this
    /// object refers to a file.
    pub fn with_dir_listing<R>(
        &self,
        f: impl FnOnce(&mut DirListing) -> R,
    ) -> Result<R, SvsmError> {
        let FsObjEntry::Directory(dh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        let mut listing = dh.listing.lock();
        Ok(f(&mut listing))
    }
}

impl Obj for FsObj {
    fn as_fs(&self) -> Option<&FsObj> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{
        SliceMutRefBuffer, SliceRefBuffer, TestFileSystemGuard, create, mkdir, open_rw, opendir,
        rmdir, unlink,
    };
    use crate::mm::alloc::{DEFAULT_TEST_MEMORY_SIZE, TestRootMem};

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_fsobj_append() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        create("fsobj_append").unwrap();
        let obj = FsObj::new_file(open_rw("fsobj_append").unwrap().with_append());
        obj.write_buffer(&SliceRefBuffer::new(b"ab")).unwrap();

        // A write after seeking back still appends.
        obj.seek(SeekMode::Absolute, 0).unwrap();
        obj.write_buffer(&SliceRefBuffer::new(b"cd")).unwrap();
        assert_eq!(obj.seek(SeekMode::End, 0).unwrap(), 4);

        let mut buf = [0u8; 4];
        obj.seek(SeekMode::Absolute, 0).unwrap();
        obj.read_buffer(&mut SliceMutRefBuffer::new(&mut buf))
            .unwrap();
        assert_eq!(&buf, b"abcd");

        // Appends through other handles do not overwrite each other, even if
        // the offset of the handle is somewhere else.
        let other = open_rw("fsobj_append").unwrap().with_append();
        assert_eq!(other.write(b"ef").unwrap(), 2);
        obj.write_buffer(&SliceRefBuffer::new(b"gh")).unwrap();
        assert_eq!(other.write(b"ij").unwrap(), 2);
        assert_eq!(obj.seek(SeekMode::End, 0).unwrap(), 10);

        let mut buf = [0u8; 10];
        obj.seek(SeekMode::Absolute, 0).unwrap();
        obj.read_buffer(&mut SliceMutRefBuffer::new(&mut buf))
            .unwrap();
        assert_eq!(&buf, b"abcdefghij");

        // An empty write does not move the offset to the end.
        obj.seek(SeekMode::Absolute, 0).unwrap();
        assert_eq!(obj.write_buffer(&SliceRefBuffer::new(b"")).unwrap(), 0);
        assert_eq!(obj.seek(SeekMode::Relative, 0).unwrap(), 0);
        assert_eq!(other.write(b"").unwrap(), 0);
        assert_eq!(other.position(), 10);
        other.seek(SeekMode::Absolute, 0).unwrap();
        assert_eq!(other.write(b"").unwrap(), 0);
        assert_eq!(other.position(), 0);

        // Cleanup
        unlink("fsobj_append").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_fsobj_directory() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        mkdir("fsobj_directory").unwrap();
        create("fsobj_directory/file").unwrap();

        // A directory object refers to its directory, a file object to none.
        let obj = FsObj::new_dir(&opendir("fsobj_directory").unwrap());
        let dir = obj.directory().unwrap();
        assert!(dir.lookup_entry("file").unwrap().is_file());
        let file = FsObj::new_file(open_rw("fsobj_directory/file").unwrap());
        assert!(file.directory().is_none());

        // The offset of a directory is the position of its next entry. Like
        // on Linux, it can be after the last entry, and cannot be relative to
        // the end.
        assert_eq!(obj.seek(SeekMode::Relative, 1).unwrap(), 1);
        assert_eq!(obj.seek(SeekMode::Relative, 5).unwrap(), 6);
        assert_eq!(obj.seek(SeekMode::Absolute, 0).unwrap(), 0);
        assert!(obj.seek(SeekMode::Relative, -1).is_err());
        assert!(obj.seek(SeekMode::End, 0).is_err());
        assert!(obj.seek(SeekMode::Data, 0).is_err());
        assert!(obj.seek(SeekMode::Hole, 0).is_err());
        assert_eq!(obj.with_dir_listing(|l| l.next).unwrap(), 0);

        // Cleanup
        unlink("fsobj_directory/file").unwrap();
        rmdir("fsobj_directory").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_fsobj_dir_position() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        mkdir("fsobj_dir").unwrap();
        create("fsobj_dir/file1").unwrap();
        create("fsobj_dir/file2").unwrap();
        let obj = FsObj::new_dir(&opendir("fsobj_dir").unwrap());

        // Reading the entries does not move the position.
        let name_at = |pos| obj.with_dir_listing(|l| l.list.get(pos).cloned()).unwrap();
        assert_eq!(name_at(1).unwrap(), "file2");
        assert!(name_at(2).is_none());
        assert_eq!(obj.with_dir_listing(|l| l.next).unwrap(), 0);

        // Like on Linux, a position after the last entry is kept.
        obj.with_dir_listing(|l| l.next = 10).unwrap();
        assert_eq!(obj.with_dir_listing(|l| l.next).unwrap(), 10);
        assert!(name_at(10).is_none());

        // Entries removed after the listing are still listed, but not found.
        let dir = obj.directory().unwrap();
        unlink("fsobj_dir/file1").unwrap();
        let name = name_at(0).unwrap();
        assert_eq!(name, "file1");
        dir.lookup_entry(&name).unwrap_err();

        // Seeking elsewhere keeps the listing, going back to the start lists
        // the entries again.
        create("fsobj_dir/file3").unwrap();
        assert_eq!(obj.seek(SeekMode::Absolute, 1).unwrap(), 1);
        assert_eq!(name_at(0).unwrap(), "file1");
        assert!(name_at(2).is_none());
        assert_eq!(obj.seek(SeekMode::Relative, -1).unwrap(), 0);
        assert_eq!(name_at(0).unwrap(), "file2");
        assert_eq!(name_at(1).unwrap(), "file3");
        assert!(name_at(2).is_none());

        // Files have no position.
        let file = FsObj::new_file(open_rw("fsobj_dir/file2").unwrap());
        file.with_dir_listing(|_| ()).unwrap_err();

        // Cleanup
        unlink("fsobj_dir/file2").unwrap();
        unlink("fsobj_dir/file3").unwrap();
        rmdir("fsobj_dir").unwrap();
    }
}
