// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2024 Intel Corporation.
//
// Author: Peter Fang <peter.fang@intel.com>

extern crate alloc;

use super::filesystem::seek_target;
use super::{Buffer, DirEntry, Directory, FileHandle, FileName, FsError};
use crate::error::SvsmError;
use crate::locking::SpinLock;
use crate::syscall::Obj;
use alloc::sync::Arc;
use alloc::vec::Vec;
use syscall::SeekMode;

#[derive(Debug)]
struct DirectoryHandle {
    dir: Arc<dyn Directory>,
    list: Vec<FileName>,
    next: SpinLock<usize>,
}

impl DirectoryHandle {
    fn new(dir: &Arc<dyn Directory>) -> Self {
        DirectoryHandle {
            dir: dir.clone(),
            list: dir.list(),
            next: SpinLock::new(0),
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
    pub fn seek(&self, mode: SeekMode, offset: i64) -> Result<usize, SvsmError> {
        match &self.entry {
            FsObjEntry::File(fh) => fh.seek(mode, offset),
            FsObjEntry::Directory(dh) => {
                let mut next = dh.next.lock();
                let base = match mode {
                    SeekMode::Absolute => 0,
                    SeekMode::Relative => *next,
                    // The end of a directory has no meaning.
                    SeekMode::End => return Err(SvsmError::FileSystem(FsError::inval())),
                };
                *next = seek_target(base, offset)?;
                Ok(*next)
            }
        }
    }

    pub fn position(&self) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        Ok(fh.position())
    }

    pub fn file_size(&self) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        Ok(fh.size())
    }

    pub fn truncate(&self, length: usize) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::FileSystem(FsError::is_dir()));
        };

        fh.truncate(length)
    }

    pub fn readdir(&self) -> Result<Option<(FileName, DirEntry)>, SvsmError> {
        let FsObjEntry::Directory(dh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        let mut next = dh.next.lock();
        let Some(name) = dh.list.get(*next) else {
            return Ok(None);
        };
        *next += 1;
        let dirent = dh.dir.lookup_entry(name)?;
        Ok(Some((name.clone(), dirent)))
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

    /// Runs `f` with the position of the directory entry that is listed
    /// next. The position is locked while `f` runs, so that listings and
    /// seeks through the same object from several threads do not interleave.
    ///
    /// # Arguments
    ///
    /// * `f` - The function that reads and updates the position.
    ///
    /// # Returns
    ///
    /// The result of `f` on success, `Err(SvsmError::NotSupported)` if this
    /// object refers to a file.
    pub fn with_dir_position<R>(&self, f: impl FnOnce(&mut usize) -> R) -> Result<R, SvsmError> {
        let FsObjEntry::Directory(dh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        let mut next = dh.next.lock();
        Ok(f(&mut next))
    }

    /// Returns the directory entry at a given position without changing the
    /// position of the object.
    ///
    /// The entries are listed when the object is created. An entry that was
    /// removed from the directory since then is reported as not found.
    ///
    /// # Arguments
    ///
    /// * `pos` - The position of the entry.
    ///
    /// # Returns
    ///
    /// The name and entry at `pos`, `Ok(None)` if `pos` is after the last
    /// entry, or an [`SvsmError`] on failure.
    pub fn dir_entry_at(&self, pos: usize) -> Result<Option<(FileName, DirEntry)>, SvsmError> {
        let FsObjEntry::Directory(dh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        let Some(name) = dh.list.get(pos) else {
            return Ok(None);
        };
        let dirent = dh.dir.lookup_entry(name)?;
        Ok(Some((name.clone(), dirent)))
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
        assert_eq!(obj.file_size().unwrap(), 4);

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
        assert_eq!(obj.file_size().unwrap(), 10);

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
        assert_eq!(obj.with_dir_position(|pos| *pos).unwrap(), 0);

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

        // Reading an entry at a position does not move the position.
        let (name, _) = obj.dir_entry_at(1).unwrap().unwrap();
        assert_eq!(name, "file2");
        assert!(obj.dir_entry_at(2).unwrap().is_none());
        assert_eq!(obj.with_dir_position(|pos| *pos).unwrap(), 0);

        // readdir() continues at a position set before.
        obj.with_dir_position(|pos| *pos = 1).unwrap();
        let (name, _) = obj.readdir().unwrap().unwrap();
        assert_eq!(name, "file2");
        assert_eq!(obj.with_dir_position(|pos| *pos).unwrap(), 2);

        // Like on Linux, a position after the last entry is kept.
        obj.with_dir_position(|pos| *pos = 10).unwrap();
        assert_eq!(obj.with_dir_position(|pos| *pos).unwrap(), 10);
        assert!(obj.dir_entry_at(10).unwrap().is_none());

        // Entries removed after the listing are not found.
        unlink("fsobj_dir/file1").unwrap();
        obj.dir_entry_at(0).unwrap_err();

        // Files have no position.
        let file = FsObj::new_file(open_rw("fsobj_dir/file2").unwrap());
        file.with_dir_position(|_| ()).unwrap_err();

        // Cleanup
        unlink("fsobj_dir/file2").unwrap();
        rmdir("fsobj_dir").unwrap();
    }
}
