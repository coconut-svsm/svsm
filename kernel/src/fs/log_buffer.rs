// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026
//
// Author: Vasant Karasulli <vkarasulli@suse.de>
//

extern crate alloc;

use crate::error::SvsmError;
use crate::fs::*;
use crate::locking::SpinLock;
use crate::syscall::Obj;
use alloc::sync::Arc;
use syscall::SeekMode;

pub fn initialize_log_buffer() -> Result<usize, SvsmError> {
    mkdir("Log").map_err(|_| SvsmError::LogError)?;
    let _handle = create("Log/logfile").map_err(|_| SvsmError::LogError)?;
    Ok(0)
}

pub fn log_write(buf: &[u8]) -> Result<usize, SvsmError> {
    let handle = open_write("Log/logfile").map_err(|_| SvsmError::LogError)?;
    handle
        .seek(SeekMode::End, 0)
        .map_err(|_| SvsmError::LogError)?;
    handle.write(buf).map_err(|_| SvsmError::LogError)
}

pub fn log_read(buf: &mut [u8]) -> Result<usize, SvsmError> {
    let handle = open_read("Log/logfile").map_err(|_| SvsmError::LogError)?;
    handle.read(buf).map_err(|_| SvsmError::LogError)
}

/// The log of a task, a write-only file that writes each line to the log
/// buffer, prefixed with the name of the task.
#[derive(Debug)]
pub struct LogFile {
    lb: SpinLock<LineBuffer>,
}

impl LogFile {
    fn new<S: AsRef<str>>(component: S) -> Self {
        Self {
            lb: SpinLock::new(LineBuffer::new(component)),
        }
    }

    /// Changes the name of the task that prefixes the lines of the log.
    pub fn rename(&self, taskname: &str) {
        self.lb.lock().set_component(taskname);
    }
}

impl File for LogFile {
    fn read(&self, _buf: &mut [u8], _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn read_buffer(&self, _buffer: &mut dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn write(&self, buf: &[u8], offset: usize) -> Result<usize, SvsmError> {
        self.lb.lock().write_buffer(buf, offset)
    }

    fn write_buffer(&self, buffer: &dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        self.lb.lock().linebuf_write(buffer)
    }

    fn truncate(&self, _size: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn size(&self) -> usize {
        0
    }
}

/// Creates the log of a task with the name `taskname`.
pub fn log_file_open(taskname: &str) -> Arc<LogFile> {
    Arc::new(LogFile::new(taskname))
}

/// Opens a log as standard output, which is write-only.
pub fn stdout_open(log_file: &Arc<LogFile>) -> Arc<dyn Obj> {
    let log_file: Arc<dyn File> = log_file.clone();
    let handle = FileHandle::new(&log_file, false, true).expect("The log cannot be executed");
    Arc::new(FsObj::new_file(handle))
}

/// An empty file, which is standard input: the SVSM has no input. It is only
/// opened for reading, so a write request fails before it reaches the file.
#[derive(Debug)]
struct EmptyFile;

impl File for EmptyFile {
    fn read(&self, _buf: &mut [u8], _offset: usize) -> Result<usize, SvsmError> {
        Ok(0)
    }

    fn read_buffer(&self, _buffer: &mut dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        Ok(0)
    }

    fn write(&self, _buf: &[u8], _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn write_buffer(&self, _buffer: &dyn Buffer, _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn truncate(&self, _size: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn size(&self) -> usize {
        0
    }
}

pub fn stdin_open() -> Arc<dyn Obj> {
    let file: Arc<dyn File> = Arc::new(EmptyFile);

    // Stdin is read-only and always at the end of the file.
    let handle = FileHandle::new(&file, true, false).expect("A read-only handle cannot fail");
    Arc::new(FsObj::new_file(handle))
}

#[cfg(all(test, test_in_svsm))]
mod tests {
    use super::*;
    use crate::task::{KernelThreadStartInfo, start_kernel_task, wait_for_termination};

    fn log_reset() -> Result<usize, SvsmError> {
        let handle = open_write("Log/logfile").map_err(|_| SvsmError::LogError)?;
        handle.truncate(0).map_err(|_| SvsmError::LogError)
    }

    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_log_buffer_basic() {
        let _ = log_reset();
        log::info!("hello world");
        let mut buf1 = [0u8; 30];
        let _ = log_read(&mut buf1);
        assert_eq!(
            str::from_utf8(&buf1).unwrap(),
            "[SVSM test task] hello world\r\n"
        );
    }

    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_log_buffer_multiple_tasks() {
        let _ = log_reset();
        log::info!("in test task");
        let task1 = start_kernel_task(KernelThreadStartInfo::new(task1, 1), "task1")
            .expect("Failed to launch request processing task");
        wait_for_termination(task1);
        let task2 = start_kernel_task(KernelThreadStartInfo::new(task2, 2), "task2")
            .expect("Failed to launch request processing task");
        wait_for_termination(task2);
        let expected = "[SVSM test task] in test task\r\n[task1] in task1\r\n[task2] in task2\r\n";
        let mut buf1 = [0u8; 67];
        let _ = log_read(&mut buf1);
        assert_eq!(str::from_utf8(&buf1).unwrap(), expected);
    }

    fn task1(start_parameter: usize) {
        assert_eq!(start_parameter, 1);
        log::info!("in task1");
    }

    fn task2(start_parameter: usize) {
        assert_eq!(start_parameter, 2);
        log::info!("in task2");
    }
}
