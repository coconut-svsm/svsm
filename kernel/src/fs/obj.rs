// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2024 Intel Corporation.
//
// Author: Peter Fang <peter.fang@intel.com>

extern crate alloc;

use super::{Buffer, DirEntry, Directory, FileHandle, FileName, FsError};
use crate::error::SvsmError;
use crate::syscall::Obj;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use syscall::SeekMode;

#[derive(Debug)]
struct DirectoryHandle {
    dir: Arc<dyn Directory>,
    list: Vec<FileName>,
    next: AtomicUsize,
}

impl DirectoryHandle {
    fn new(dir: &Arc<dyn Directory>) -> Self {
        DirectoryHandle {
            dir: dir.clone(),
            list: dir.list(),
            next: AtomicUsize::new(0),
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
    pub fn seek(&self, mode: SeekMode, offset: i64) -> Result<usize, SvsmError> {
        let FsObjEntry::File(fh) = &self.entry else {
            return Err(SvsmError::NotSupported);
        };

        fh.seek(mode, offset)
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

        let next = dh.next.fetch_add(1, Ordering::Relaxed);
        if let Some(name) = dh.list.get(next) {
            let dirent = dh.dir.lookup_entry(name)?;
            Ok(Some((name.clone(), dirent)))
        } else {
            dh.next.fetch_sub(1, Ordering::Relaxed);
            Ok(None)
        }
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

        // Cleanup
        unlink("fsobj_directory/file").unwrap();
        rmdir("fsobj_directory").unwrap();
    }
}
