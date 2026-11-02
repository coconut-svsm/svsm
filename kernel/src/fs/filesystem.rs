// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use super::ramfs::RamDirectory;
use super::*;

use crate::error::SvsmError;
use crate::locking::{RWLock, SpinLock};
use crate::mm::PageRef;

use syscall::SeekMode;

extern crate alloc;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Adds the signed offset of an lseek() to a base position.
///
/// Returns an error if the result would be negative or too large.
pub(super) fn seek_target(base: usize, offset: i64) -> Result<usize, SvsmError> {
    i64::try_from(base)
        .ok()
        .and_then(|base| base.checked_add(offset))
        .and_then(|pos| usize::try_from(pos).ok())
        .ok_or(SvsmError::FileSystem(FsError::inval()))
}

/// Keeps a file from being written while a program runs from it, see
/// [`FileHandle::deny_write()`].
#[derive(Debug)]
pub struct DenyWrite {
    file: Arc<dyn File>,
}

impl Drop for DenyWrite {
    fn drop(&mut self) {
        if let Some(access) = self.file.write_access() {
            access.allow();
        }
    }
}

/// Represents a handle used for file operations in a thread-safe manner.
#[derive(Debug)]
pub struct FileHandle {
    file: Arc<dyn File>,
    /// Current file offset for read/write operations. Use a spinlock
    /// to serialize updates when reading or writing using this handle.
    /// Synchronized access to the file itself from other handles is
    /// handled by the File trait itself, as it is Sync and its methods
    /// take `&self`.
    current: SpinLock<usize>,
    /// True when file is open for reading
    read: bool,
    /// True when file is open for writing
    write: bool,
    /// True when every write goes to the end of the file
    append: bool,
}

impl FileHandle {
    /// Create a new file handle instance.
    ///
    /// # Returns
    ///
    /// The handle on success. [`FsError::TextBusy`] if the handle is for
    /// writing and a program runs from the file.
    pub fn new(file: &Arc<dyn File>, read: bool, write: bool) -> Result<Self, SvsmError> {
        if write {
            if let Some(access) = file.write_access() {
                access.get()?;
            }
        }
        Ok(Self {
            file: file.clone(),
            current: SpinLock::new(0),
            read,
            write,
            append: false,
        })
    }

    /// Keeps the file from being written while a program runs from it.
    ///
    /// # Returns
    ///
    /// A guard, which allows writing again when it is dropped.
    /// [`FsError::TextBusy`] if the file is open for writing.
    pub fn deny_write(&self) -> Result<DenyWrite, SvsmError> {
        if let Some(access) = self.file.write_access() {
            access.deny()?;
        }
        Ok(DenyWrite {
            file: self.file.clone(),
        })
    }

    /// Makes every write of this handle go to the end of the file, wherever the
    /// current file offset is, like the Linux `O_APPEND`.
    pub fn with_append(mut self) -> Self {
        self.append = true;
        self
    }

    /// Check whether FileHandle is open for reading.
    #[inline]
    pub fn readable(&self) -> bool {
        self.read
    }

    /// Check whether FileHandle is open for writing.
    #[inline]
    pub fn writable(&self) -> bool {
        self.write
    }

    fn check_read(&self) -> Result<(), SvsmError> {
        if !self.read {
            Err(SvsmError::FileSystem(FsError::write_only()))
        } else {
            Ok(())
        }
    }

    pub(super) fn check_write(&self) -> Result<(), SvsmError> {
        if !self.write {
            Err(SvsmError::FileSystem(FsError::read_only()))
        } else {
            Ok(())
        }
    }

    /// Used to read contents from the file handle.
    ///
    /// # Arguments
    ///
    /// - `buf`: buffer to read the file contents to
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes read if successful, or an [`SvsmError`] if there was a problem
    /// during the read operation.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, SvsmError> {
        self.check_read()?;
        let mut current = self.current.lock();
        let result = self.file.read(buf, *current);
        if let Ok(v) = result {
            *current += v;
        }
        result
    }

    /// Read contents from the file to a [`Buffer`].
    ///
    /// # Arguments
    ///
    /// - `buffer`: [`Buffer`] Object to store data in.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes read if successful, or an [`SvsmError`] if there was a problem
    /// during the read operation.
    pub fn read_buffer(&self, buffer: &mut dyn Buffer) -> Result<usize, SvsmError> {
        self.check_read()?;
        let mut current = self.current.lock();
        let result = self.file.read_buffer(buffer, *current);
        if let Ok(bytes) = result {
            *current += bytes;
        }
        result
    }

    /// Used to write contents to the file handle
    ///
    /// # Arguments
    ///
    /// - `buf`: buffer which holds the contents to be written to the file.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes written if successful, or an [`SvsmError`] if there was a problem
    /// during the write operation.
    pub fn write(&self, buf: &[u8]) -> Result<usize, SvsmError> {
        self.check_write()?;
        let mut current = self.current.lock();
        if self.append {
            let (offset, written) = self.file.append(buf)?;
            // The offset only moves if something was written.
            if written > 0 {
                *current = offset + written;
            }
            return Ok(written);
        }

        let result = self.file.write(buf, *current);
        if let Ok(num) = result {
            *current += num;
        }
        result
    }

    /// Write data to the file via a [`Buffer`].
    ///
    /// # Arguments
    ///
    /// - `buffer`: [`Buffer`] Object to write data from.
    ///
    /// # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the number of
    /// bytes written if successful, or an [`SvsmError`] if the operation
    /// failed.
    pub fn write_buffer(&self, buffer: &dyn Buffer) -> Result<usize, SvsmError> {
        self.check_write()?;
        let mut current = self.current.lock();
        if self.append {
            let (offset, written) = self.file.append_buffer(buffer)?;
            // The offset only moves if something was written.
            if written > 0 {
                *current = offset + written;
            }
            return Ok(written);
        }

        let result = self.file.write_buffer(buffer, *current);
        if let Ok(bytes) = result {
            *current += bytes;
        }
        result
    }

    /// Used to truncate the file to the specified size.
    ///
    ///  # Arguments
    ///
    ///  - `offset`: specifies the size in bytes to which the file
    ///    git  is to be truncated.
    ///
    ///  # Returns
    ///
    /// [`Result<usize, SvsmError>`]: A [`Result`] containing the size of the
    /// file after truncation if successful, or an [`SvsmError`] if there was
    /// a problem during the truncate operation.
    pub fn truncate(&self, offset: usize) -> Result<usize, SvsmError> {
        self.check_write()?;
        self.file.truncate(offset)
    }

    /// Change the current file offset like the Linux lseek().
    ///
    /// The offset is added to the start of the file, the current file offset
    /// or the end of the file, depending on the mode. The new file offset can
    /// be after the end of the file. Reading there returns no data, and
    /// writing extends the file with zeros.
    ///
    /// The file has no holes: all of it is data, followed by a hole at the
    /// end. So [`SeekMode::Data`] keeps the offset, [`SeekMode::Hole`] moves it
    /// to the end, and both fail if the offset is not inside the file.
    ///
    /// # Arguments
    ///
    /// - `mode`: base the offset is added to, or what to look for.
    /// - `offset`: signed value to add to the base, or where to start looking.
    ///
    /// # Returns
    ///
    /// The new file offset, or an error if it would be negative or too large,
    /// or is not inside the file for [`SeekMode::Data`] and [`SeekMode::Hole`].
    pub fn seek(&self, mode: SeekMode, offset: i64) -> Result<usize, SvsmError> {
        let mut current = self.current.lock();
        let pos = match mode {
            SeekMode::Absolute => seek_target(0, offset)?,
            SeekMode::Relative => seek_target(*current, offset)?,
            SeekMode::End => seek_target(self.file.size(), offset)?,
            SeekMode::Data | SeekMode::Hole => {
                let size = self.file.size();
                let pos = usize::try_from(offset)
                    .ok()
                    .filter(|pos| *pos < size)
                    .ok_or(SvsmError::FileSystem(FsError::out_of_range()))?;
                if matches!(mode, SeekMode::Hole) {
                    size
                } else {
                    pos
                }
            }
        };
        *current = pos;
        Ok(pos)
    }

    /// Used to get the size of the file.
    ///
    /// # Returns
    ///
    /// Size of the file in bytes.
    pub fn size(&self) -> usize {
        self.file.size()
    }

    pub fn position(&self) -> usize {
        *self.current.lock()
    }

    pub fn mapping(&self, offset: usize) -> Option<PageRef> {
        self.file.mapping(offset)
    }
}

impl Drop for FileHandle {
    fn drop(&mut self) {
        if self.write {
            if let Some(access) = self.file.write_access() {
                access.put();
            }
        }
    }
}

/// Represents SVSM filesystem
#[derive(Debug)]
struct SvsmFs {
    root: Option<Arc<RamDirectory>>,
}

impl SvsmFs {
    const fn new() -> Self {
        SvsmFs { root: None }
    }

    /// Used to set the root directory of the SVSM filesystem.
    ///
    /// # Arguments
    ///
    /// - `root`: represents directory which is to be set
    ///   as the root of the filesystem.
    fn initialize(&mut self, root: &Arc<RamDirectory>) {
        assert!(!self.initialized());
        self.root = Some(root.clone());
    }

    #[cfg(all(any(test, fuzzing), not(test_in_svsm)))]
    fn uninitialize(&mut self) {
        self.root = None;
    }

    /// Used to check if the filesystem is initialized.
    ///
    /// # Returns
    ///
    /// [`bool`]: If the filesystem is initialized.
    fn initialized(&self) -> bool {
        self.root.is_some()
    }

    /// Used to get the root directory of the filesystem.
    ///
    /// # Returns
    ///
    /// [`Arc<dyn Directory>`]: root directory of the filesystem.
    fn root_dir(&self) -> Arc<dyn Directory> {
        assert!(self.initialized());
        self.root.as_ref().unwrap().clone()
    }
}

static FS_ROOT: RWLock<SvsmFs> = RWLock::new(SvsmFs::new());

/// Used to initialize the filesystem with an empty root directory.
pub fn initialize_fs() {
    let root_dir = Arc::new(RamDirectory::new());

    FS_ROOT.lock_write().initialize(&root_dir);
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(test_in_svsm, derive(Clone, Copy))]
#[derive(Debug)]
pub struct TestFileSystemGuard;

#[cfg(any(test, fuzzing))]
impl TestFileSystemGuard {
    /// Create a test filesystem.
    ///
    /// When running as a regular test in userspace:
    ///
    ///   * Creating the struct via `setup()` will initialize an empty
    ///     filesystem.
    ///   * Dropping the struct will cause the filesystem to
    ///     uninitialize.
    ///
    /// When running inside the SVSM, creating or dropping the struct
    /// is a no-op, as the filesystem is managed by the SVSM kernel.
    #[must_use = "filesystem guard must be held for the whole test"]
    pub fn setup() -> Self {
        #[cfg(not(test_in_svsm))]
        initialize_fs();
        Self
    }
}

#[cfg(all(any(test, fuzzing), not(test_in_svsm)))]
impl Drop for TestFileSystemGuard {
    fn drop(&mut self) {
        // Uninitialize the filesystem only if running in userspace.
        FS_ROOT.lock_write().uninitialize();
    }
}

/// Used to get an iterator over all the directory and file names contained in a path.
/// Directory name or file name in the path can be an empty value.
///
///  # Argument
///
///  `path`: path to be split.
///
///  # Returns
///
///  [`impl Iterator <Item = &str> + DoubleEndedIterator`]: iterator over all the
///  directory and file names in the path.
fn split_path_allow_empty(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|x| !x.is_empty())
}

/// Used to get an iterator over all the directory and file names contained in a path.
/// This function performs error checking.
///
/// # Argument
///
/// `path`: path to be split.
///
/// # Returns
///
///  [`impl Iterator <Item = &str> + DoubleEndedIterator`]: iterator over all the
///  directory and file names in the path.
fn split_path(path: &str) -> Result<impl DoubleEndedIterator<Item = &str>, SvsmError> {
    let mut path_items = split_path_allow_empty(path).peekable();
    path_items
        .peek()
        .ok_or(SvsmError::FileSystem(FsError::inval()))?;
    Ok(path_items)
}

/// Used to perform a walk over the items in a path while checking
/// each item is a directory, starting at the given directory.
///
/// # Argument
///
/// `path_items`: contains items in a path.
///
/// # Returns
///
/// [`Result<Arc<dyn Directory>, SvsmError>`]: [`Result`] containing the
/// directory corresponding to the path if successful, or [`SvsmError`]
/// if there is an error.
fn walk_path<'a, I>(dir: Arc<dyn Directory>, path_items: I) -> Result<Arc<dyn Directory>, SvsmError>
where
    I: Iterator<Item = &'a str>,
{
    let mut current_dir = dir;

    for item in path_items {
        let dir_entry = current_dir.lookup_entry(item)?;
        current_dir = match dir_entry {
            DirEntry::File(_) => return Err(SvsmError::FileSystem(FsError::is_file())),
            DirEntry::Directory(dir) => dir,
        };
    }

    Ok(current_dir)
}

/// Used to perform a walk over the items in a path while checking
/// each item is a directory, starting at the root directory.
///
/// # Argument
///
/// `path_items`: contains items in a path.
///
/// # Returns
///
/// [`Result<Arc<dyn Directory>, SvsmError>`]: [`Result`] containing the
/// directory corresponding to the path if successful, or [`SvsmError`]
/// if there is an error.
fn walk_path_from_root<'a, I>(path_items: I) -> Result<Arc<dyn Directory>, SvsmError>
where
    I: Iterator<Item = &'a str>,
{
    let fs_root = FS_ROOT.lock_read();
    let root = fs_root.root_dir();
    drop(fs_root);

    walk_path(root, path_items)
}

/// Used to perform a walk over the items in a path while checking
/// each existing item is a directory, while creating a directory
/// for each non-existing item.
///
/// # Argument
///
/// `path_items`: contains items in a path.
///
/// # Returns
///
/// [`Result<Arc<dyn Directory>, SvsmError>`]: [`Result`] containing the
/// directory corresponding to the path if successful, or [`SvsmError`]
/// if there is an error.
fn walk_path_create<'a, I>(path_items: I) -> Result<Arc<dyn Directory>, SvsmError>
where
    I: Iterator<Item = &'a str>,
{
    let fs_root = FS_ROOT.lock_read();
    let mut current_dir = fs_root.root_dir();
    drop(fs_root);

    for item in path_items {
        let dir_name = FileName::from(item);
        let lookup = current_dir.lookup_entry(&dir_name);
        let dir_entry = match lookup {
            Ok(entry) => entry,
            Err(_) => DirEntry::Directory(current_dir.create_directory(dir_name)?),
        };
        current_dir = match dir_entry {
            DirEntry::File(_) => return Err(SvsmError::FileSystem(FsError::is_file())),
            DirEntry::Directory(dir) => dir,
        };
    }

    Ok(current_dir)
}

/// Open a file to get the file handle for further file operations. Starts
/// file-name search from a given root directory.
///
/// # Argument
///
/// `root_dir`: Pointer to root directory object.
/// `path`: Path of the file to be opened.
/// `read`: When true, file is open for reading.
/// `write`: When true, file is open for writing.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// of the opened file if the file exists, [`SvsmError`] otherwise.
pub fn open_root(
    root_dir: Arc<dyn Directory>,
    path: &str,
    read: bool,
    write: bool,
) -> Result<FileHandle, SvsmError> {
    let mut path_items = split_path(path)?;
    let file_name = path_items.next_back().unwrap();
    let current_dir = walk_path(root_dir, path_items)?;

    let dir_entry = current_dir.lookup_entry(file_name)?;

    match dir_entry {
        DirEntry::Directory(_) => Err(SvsmError::FileSystem(FsError::is_dir())),
        DirEntry::File(f) => FileHandle::new(&f, read, write),
    }
}

/// Looks up the file or directory a path refers to, starting at a given
/// directory.
///
/// # Arguments
///
/// `root_dir`: Directory to start walking `path` from.
/// `path`: Path of the entry. A path without any name, like `""` or `/`,
/// refers to `root_dir` itself.
///
/// # Returns
///
/// [`Result<DirEntry, SvsmError>`]: [`Result`] containing the [`DirEntry`]
/// the path refers to if it exists, [`SvsmError`] otherwise.
pub fn lookup_root(root_dir: Arc<dyn Directory>, path: &str) -> Result<DirEntry, SvsmError> {
    let mut path_items = split_path_allow_empty(path);
    let Some(entry_name) = path_items.next_back() else {
        return Ok(DirEntry::Directory(root_dir));
    };
    let dir = walk_path(root_dir, path_items)?;

    dir.lookup_entry(entry_name)
}

/// Open a file to get the file handle for further file operations.
///
/// # Argument
///
/// `path`: path of the file to be opened.
/// `read`: When true, file is open for reading.
/// `write`: When true, file is open for writing.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// of the opened file if the file exists, [`SvsmError`] otherwise.
pub fn open(path: &str, read: bool, write: bool) -> Result<FileHandle, SvsmError> {
    let fs_root = FS_ROOT.lock_read();
    let root_dir = fs_root.root_dir();
    drop(fs_root);

    open_root(root_dir, path, read, write)
}

/// Open a file to get the file handle for reading.
///
/// # Argument
///
/// `path`: path of the file to be opened.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// of the opened file if the file exists, [`SvsmError`] otherwise.
pub fn open_read(path: &str) -> Result<FileHandle, SvsmError> {
    open(path, true, false)
}

/// Open a file to get the file handle for writing.
///
/// # Argument
///
/// `path`: path of the file to be opened.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// of the opened file if the file exists, [`SvsmError`] otherwise.
pub fn open_write(path: &str) -> Result<FileHandle, SvsmError> {
    open(path, false, true)
}

/// Open a file to get the file handle for reading and writing.
///
/// # Argument
///
/// `path`: path of the file to be opened.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// of the opened file if the file exists, [`SvsmError`] otherwise.
pub fn open_rw(path: &str) -> Result<FileHandle, SvsmError> {
    open(path, true, true)
}

/// Used to open a directory object.
///
/// # Argument
///
/// `path_items`: contains items in a path.
///
/// # Returns
///
/// [`Result<Arc<dyn Directory>, SvsmError>`]: [`Result`] containing the
/// directory corresponding to the path if successful, or [`SvsmError`]
/// if there is an error.
pub fn opendir(path: &str) -> Result<Arc<dyn Directory>, SvsmError> {
    // Skip checking empty path since opendir walks the path from root, and even
    // if path were empty the root directory will be returned.
    let items = split_path_allow_empty(path);
    walk_path_from_root(items)
}

/// Create a file with the given path from a given root directory.
///
/// # Argument
///
/// `root_dir`: Pointer to root directory object.
/// `path`: path of the file to be created.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// for the opened file if successful, [`SvsmError`] otherwise.
pub fn create_root(root_dir: Arc<dyn Directory>, path: &str) -> Result<FileHandle, SvsmError> {
    let file = create_file_root(root_dir, path)?;

    // File open for reading and writing
    FileHandle::new(&file, true, true)
}

/// Create a file with the given path from a given root directory, and return
/// the file, so that it can be opened with any access.
///
/// # Argument
///
/// `root_dir`: Pointer to root directory object.
/// `path`: path of the file to be created.
///
/// # Returns
///
/// [`Result<Arc<dyn File>, SvsmError>`]: [`Result`] containing the new file
/// if successful, [`SvsmError`] otherwise.
pub fn create_file_root(
    root_dir: Arc<dyn Directory>,
    path: &str,
) -> Result<Arc<dyn File>, SvsmError> {
    let mut path_items = split_path(path)?;
    let file_name = FileName::from(path_items.next_back().unwrap());
    let current_dir = walk_path(root_dir, path_items)?;

    current_dir.create_file(file_name)
}

/// Create a file with the given path from the file-system root.
///
/// # Argument
///
/// `path`: path of the file to be created.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// for the opened file if successful, [`SvsmError`] otherwise.
pub fn create(path: &str) -> Result<FileHandle, SvsmError> {
    let fs_root = FS_ROOT.lock_read();
    let root_dir = fs_root.root_dir();
    drop(fs_root);

    create_root(root_dir, path)
}

/// Used to create a file and the missing subdirectories in the given path.
///
/// # Argument
///
/// `path`: path of the file to be created.
///
/// # Returns
///
/// [`Result<FileHandle, SvsmError>`]: [`Result`] containing the [`FileHandle`]
/// for the opened file if successful, [`SvsmError`] otherwise.
pub fn create_all(path: &str) -> Result<FileHandle, SvsmError> {
    let mut path_items = split_path(path)?;
    let file_name = FileName::from(path_items.next_back().unwrap());
    let current_dir = walk_path_create(path_items)?;

    if file_name.is_empty() {
        return Err(SvsmError::FileSystem(FsError::inval()));
    }

    let file = current_dir.create_file(file_name)?;

    FileHandle::new(&file, true, true)
}

/// Create a directory with the given path relative to a given root directory.
///
/// # Argument
///
/// `root_dir`: Directory to start walking `path` from.
/// `path`: path of the directory to be created.
///
/// # Returns
///
/// [`Result<(), SvsmError>`]: [`Result`] containing the unit
/// value if successful,  [`SvsmError`] otherwise. A path without any name,
/// like `/`, refers to `root_dir` itself, which cannot be created.
pub fn mkdir_root(root_dir: Arc<dyn Directory>, path: &str) -> Result<(), SvsmError> {
    let mut path_items = split_path_allow_empty(path);
    let Some(dir_name) = path_items.next_back() else {
        return Err(SvsmError::FileSystem(FsError::file_exists()));
    };
    let dir_name = FileName::from(dir_name);
    let current_dir = walk_path(root_dir, path_items)?;

    current_dir.create_directory(dir_name)?;

    Ok(())
}

/// Create a directory with the given path relative to the file-system root.
///
/// # Argument
///
/// `path`: path of the directory to be created.
///
/// # Returns
///
/// [`Result<(), SvsmError>`]: [`Result`] containing the unit
/// value if successful,  [`SvsmError`] otherwise.
pub fn mkdir(path: &str) -> Result<(), SvsmError> {
    let fs_root = FS_ROOT.lock_read();
    let root_dir = fs_root.root_dir();
    drop(fs_root);

    mkdir_root(root_dir, path)
}

/// Unlink a file from its parent directory.
///
/// # Argument
///
/// `root_dir`: Directory to start walking `path` from.
/// `path`: path of the file or directory to be created.
///
/// # Returns
///
/// [`Result<(), SvsmError>`]: [`Result`] containing the unit
/// value if successful,  [`SvsmError`] otherwise. A path without any name,
/// like `/`, refers to `root_dir`, which is a directory.
pub fn unlink_root(root_dir: Arc<dyn Directory>, path: &str) -> Result<(), SvsmError> {
    let mut path_items = split_path_allow_empty(path);
    let Some(entry_name) = path_items.next_back() else {
        return Err(SvsmError::FileSystem(FsError::is_dir()));
    };
    let dir = walk_path(root_dir, path_items)?;

    match dir.lookup_entry(entry_name)? {
        DirEntry::File(_) => dir.unlink(entry_name),
        DirEntry::Directory(_) => Err(SvsmError::FileSystem(FsError::is_dir())),
    }
}

/// Unlink a file from its parent directory.
///
/// # Arguments
///
/// `path`: path of the file to unlink relative to the file-system root.
///
/// # Returns
///
/// [`Result<(), SvsmError>`]: [`Result`] containing the unit
/// value if successful,  [`SvsmError`] otherwise.
pub fn unlink(path: &str) -> Result<(), SvsmError> {
    let fs_root = FS_ROOT.lock_read();
    let root_dir = fs_root.root_dir();
    drop(fs_root);

    unlink_root(root_dir, path)
}

/// Removes a directory
///
/// # Arguments
///
/// `root_dir`: Directory to start walking `path` from.
/// `path`: path of the directory to be removed.
///
/// # Returns
///
/// Returns `Ok(())` on success and an `SvsmError` value otherwise. Failure
/// cases can be if the directory is not empty or there is a concurrent removal
/// in progress. A path without any name, like `/`, refers to `root_dir`,
/// which cannot be removed.
pub fn rmdir_root(root_dir: Arc<dyn Directory>, path: &str) -> Result<(), SvsmError> {
    let mut path_items = split_path_allow_empty(path);
    let Some(entry_name) = path_items.next_back() else {
        return Err(SvsmError::FileSystem(FsError::busy()));
    };
    let dir = walk_path(root_dir, path_items)?;

    match dir.lookup_entry(entry_name)? {
        DirEntry::File(_) => Err(SvsmError::FileSystem(FsError::is_file())),
        DirEntry::Directory(target) => {
            target.prepare_remove()?;
            dir.unlink(entry_name)
        }
    }
}

/// Removes a directory relative to file-system root.
///
/// # Arguments
///
/// `path`: path of the directory to be removed.
///
/// # Returns
///
/// Returns `Ok(())` on success and an `SvsmError` value otherwise. Failure
/// cases can be if the directory is not empty or there is a concurrent removal
/// in progress.
pub fn rmdir(path: &str) -> Result<(), SvsmError> {
    let fs_root = FS_ROOT.lock_read();
    let root_dir = fs_root.root_dir();
    drop(fs_root);

    rmdir_root(root_dir, path)
}

/// Used to list the contents of a directory.
///
/// # Argument
///
/// `path`: path of the directory to be listed.
/// # Returns
///
/// [`Result<(), SvsmError>`]: [`Result`] containing the [`Vec`]
/// of directory entries if successful,  [`SvsmError`] otherwise.
pub fn list_dir(path: &str) -> Result<Vec<FileName>, SvsmError> {
    let dir = opendir(path)?;
    Ok(dir.list())
}

/// Looks for a directory entry using a relative path.
///
/// # Argument
///
/// - `dir`: directory to be found in the relative path.
/// - `relative_path`: contains items in the relative path.
///
/// # Returns
///
/// [`Result<Arc<dyn Directory>, SvsmError>`]: [`Result`] containing the
/// directory corresponding to the relative path if successful,
/// or [`SvsmError`] if there is an error.
pub fn find_dir(
    dir: Arc<dyn Directory>,
    relative_path: &str,
) -> Result<Arc<dyn Directory>, SvsmError> {
    if relative_path.is_empty() {
        return Err(SvsmError::FileSystem(FsError::inval()));
    }
    let items = split_path_allow_empty(relative_path);
    walk_path(dir, items)
}

/// Used to read from a file handle.
///
/// # Arguments
///
/// - `fh`: Filehandle to be read.
/// - `buf`: buffer to read the file contents into.
///
/// # Returns
///
/// [`Result<usize, SvsmError>`]: [`Result`] containing the number
/// of bytes read if successful,  [`SvsmError`] otherwise.
pub fn read(fh: &FileHandle, buf: &mut [u8]) -> Result<usize, SvsmError> {
    fh.read(buf)
}

/// Used to write into file handle.
///
/// # Arguments
///
/// - `fh`: Filehandle to be written.
/// - `buf`: buffer containing the data to be written.
///
/// # Returns
///
/// [`Result<usize, SvsmError>`]: [`Result`] containing the number
/// of bytes written if successful,  [`SvsmError`] otherwise.
pub fn write(fh: &FileHandle, buf: &[u8]) -> Result<usize, SvsmError> {
    fh.write(buf)
}

/// Truncate file at a given offset.
///
/// # Arguments:
///
/// - `fh`: FileHandle of file to truncate.
/// - `offset`: File offset to truncate at.
///
/// # Returns:
///
/// [`Result<usize, SvsmError>`]: [`Result`] containing the file size if
/// successful,  [`SvsmError`] otherwise.
pub fn truncate(fh: &FileHandle, offset: usize) -> Result<usize, SvsmError> {
    fh.truncate(offset)
}

/// Return position of file read/write pointer.
///
/// # Arguments:
///
/// - `fh`: FileHandle to get position from.
///
/// # Returns:
///
/// Current position of the file pointer.
pub fn position(fh: &FileHandle) -> usize {
    fh.position()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::alloc::{DEFAULT_TEST_MEMORY_SIZE, TestRootMem};

    #[test]
    fn create_dir() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        // Create file - should fail as directory does not exist yet
        create("test1/file1").unwrap_err();

        // Create directory
        mkdir("test1").unwrap();

        // Check double-create
        mkdir("test1").unwrap_err();

        // Check if it appears in the listing
        let root_list = list_dir("").unwrap();
        assert!(root_list.iter().any(|f| f == "test1"));

        // Try again - should succeed now
        create("test1/file1").unwrap();

        // Cleanup
        unlink("test1/file1").unwrap();
        rmdir("test1").unwrap();
    }

    #[test]
    fn create_and_unlink_file() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        create("test1").unwrap();

        // Check if it appears in the listing
        let root_list = list_dir("").unwrap();
        assert!(root_list.iter().any(|f| f == "test1"));

        // Try creating again as file - should fail
        create("test1").unwrap_err();

        // Try creating again as directory - should fail
        mkdir("test1").unwrap_err();

        // Try creating a different dir
        mkdir("test2").unwrap();

        // Unlink file
        unlink("test1").unwrap();

        // Check if it is removed from the listing
        let root_list = list_dir("").unwrap();
        assert!(!root_list.iter().any(|f| f == "test1"));
        assert!(root_list.iter().any(|f| f == "test2"));

        // Cleanup
        rmdir("test2").unwrap();
    }

    #[test]
    fn create_sub_dir() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        // Create file - should fail as directory does not exist yet
        create("test1/test2/file1").unwrap_err();

        // Create directory
        mkdir("test1").unwrap();

        // Create sub-directory
        mkdir("test1/test2").unwrap();

        // Check if it appears in the listing
        let list = list_dir("test1/").unwrap();
        assert_eq!(list, ["test2"]);

        // Try again - should succeed now
        create("test1/test2/file1").unwrap();

        // Check if it appears in the listing
        let list = list_dir("test1/test2/").unwrap();
        assert_eq!(list, ["file1"]);

        // Cleanup
        unlink("test1/test2/file1").unwrap();
        rmdir("test1/test2").unwrap();
        rmdir("test1/").unwrap();
    }

    #[test]
    fn test_unlink() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        // Create directory
        mkdir("test1").unwrap();

        // Creating files
        create("test1/file1").unwrap();
        create("test1/file2").unwrap();

        // Check if they appears in the listing
        let list = list_dir("test1").unwrap();
        assert_eq!(list, ["file1", "file2"]);

        // Unlink non-existent file
        unlink("test2").unwrap_err();

        // Unlink existing file
        unlink("test1/file1").unwrap();

        // Check if it is removed from the listing
        let list = list_dir("test1").unwrap();
        assert_eq!(list, ["file2"]);

        // Cleanup
        unlink("test1/file2").unwrap();
        rmdir("test1").unwrap();
    }

    #[test]
    fn test_open_read_write_seek() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        // Create directory
        mkdir("test1").unwrap();

        // Try again - should succeed now
        create("test1/file1").unwrap();

        // Try to open non-existent file
        open_rw("test1/file2").unwrap_err();

        let fh = open_rw("test1/file1").unwrap();

        assert!(fh.size() == 0);

        let buf: [u8; 512] = [0xff; 512];
        let result = write(&fh, &buf).unwrap();
        assert_eq!(result, 512);

        assert_eq!(fh.size(), 512);

        fh.seek(SeekMode::Absolute, 256).unwrap();
        let buf2: [u8; 512] = [0xcc; 512];
        let result = write(&fh, &buf2).unwrap();
        assert_eq!(result, 512);

        assert_eq!(fh.size(), 768);

        let mut buf3: [u8; 1024] = [0; 1024];
        fh.seek(SeekMode::Absolute, 0).unwrap();
        let result = read(&fh, &mut buf3).unwrap();
        assert_eq!(result, 768);

        for (i, elem) in buf3.iter().enumerate() {
            let expected: u8 = if i < 256 {
                0xff
            } else if i < 768 {
                0xcc
            } else {
                0x0
            };
            assert!(*elem == expected);
        }

        // Cleanup
        unlink("test1/file1").unwrap();
        rmdir("test1").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_lookup_root() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        mkdir("test1").unwrap();
        create("test1/file1").unwrap();
        let root = opendir("/").unwrap();

        // Paths without names refer to the starting directory.
        assert!(lookup_root(root.clone(), "").unwrap().is_dir());
        assert!(lookup_root(root.clone(), "/").unwrap().is_dir());

        assert!(lookup_root(root.clone(), "test1").unwrap().is_dir());
        assert!(lookup_root(root.clone(), "/test1/file1").unwrap().is_file());

        // Lookup relative to a sub-directory.
        let dir = opendir("test1").unwrap();
        assert!(lookup_root(dir, "file1").unwrap().is_file());

        // Entries that do not exist, and files used as directories.
        lookup_root(root.clone(), "test2").unwrap_err();
        lookup_root(root.clone(), "test1/file1/file2").unwrap_err();

        // Cleanup
        unlink("test1/file1").unwrap();
        rmdir("test1").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_create_file_root() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        let root = opendir("/").unwrap();

        // The file that is returned can be opened with any access.
        let file = create_file_root(root.clone(), "new_file").unwrap();
        let handle = FileHandle::new(&file, false, true).unwrap();
        assert_eq!(handle.write(b"abc").unwrap(), 3);
        assert_eq!(open_read("new_file").unwrap().size(), 3);

        // Creating it again fails.
        let err = create_file_root(root.clone(), "new_file").err().unwrap();
        assert!(matches!(err, SvsmError::FileSystem(FsError::FileExists)));

        // Cleanup
        unlink("new_file").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_path_type_errors() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        mkdir("dir").unwrap();
        create("dir/file").unwrap();

        // A directory is not a file.
        let err = open_rw("dir").unwrap_err();
        assert!(matches!(err, SvsmError::FileSystem(FsError::IsDir)));
        // A path without any name is the root directory.
        let err = unlink("/").unwrap_err();
        assert!(matches!(err, SvsmError::FileSystem(FsError::IsDir)));

        // A file in the middle of a path is not a directory.
        let err = open_rw("dir/file/other").unwrap_err();
        assert!(matches!(err, SvsmError::FileSystem(FsError::IsFile)));
        let err = mkdir("dir/file/other").unwrap_err();
        assert!(matches!(err, SvsmError::FileSystem(FsError::IsFile)));

        // A path that does not exist is not found.
        let err = open_rw("dir/other").unwrap_err();
        assert!(matches!(err, SvsmError::FileSystem(FsError::FileNotFound)));

        // Cleanup
        unlink("dir/file").unwrap();
        rmdir("dir").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_deny_write() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        let is_text_busy = |err| matches!(err, SvsmError::FileSystem(FsError::TextBusy));

        // A file open for writing cannot be executed.
        let writer = create("file").unwrap();
        let reader = open_read("file").unwrap();
        assert!(is_text_busy(reader.deny_write().unwrap_err()));
        drop(writer);

        // A file that is executed cannot be opened for writing, but for
        // reading, until the last program stops running from it.
        let exe1 = reader.deny_write().unwrap();
        let exe2 = reader.deny_write().unwrap();
        assert!(is_text_busy(open_rw("file").unwrap_err()));
        assert!(open_read("file").is_ok());
        drop(exe1);
        assert!(is_text_busy(open_write("file").unwrap_err()));
        drop(exe2);
        drop(open_rw("file").unwrap());

        unlink("file").unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore = "inline assembly")]
    fn test_multiple_file_handles() {
        let _test_mem = TestRootMem::setup(DEFAULT_TEST_MEMORY_SIZE);
        let _test_fs = TestFileSystemGuard::setup();

        // Create file
        let fh1 = create("file").unwrap();
        assert_eq!(fh1.size(), 0);

        let buf1: [u8; 6144] = [0xff; 6144];
        let result = fh1.write(&buf1).unwrap();
        assert_eq!(result, 6144);
        assert_eq!(fh1.size(), 6144);

        // Another handle to the same file
        let fh2 = open_rw("file").unwrap();
        assert_eq!(fh2.size(), 6144);

        let mut buf2: [u8; 4096] = [0; 4096];
        let result = fh2.read(&mut buf2).unwrap();
        assert_eq!(result, 4096);

        for elem in &buf2 {
            assert_eq!(*elem, 0xff);
        }

        fh1.truncate(2048).unwrap();

        let result = fh2.read(&mut buf2).unwrap();
        assert_eq!(result, 0);

        // Cleanup
        unlink("file").unwrap();
    }
}
