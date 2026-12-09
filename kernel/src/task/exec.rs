// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;

use super::tasks::init_user_context;
use super::{Task, TaskPointer};
use crate::address::{Address, VirtAddr};
use crate::cpu::X86ExceptionContext;
use crate::cpu::percpu::current_task;
use crate::error::SvsmError;
use crate::fs::{Directory, FileHandle, open_read, open_root};
use crate::mm::vm::{VMFileMappingFlags, VMR, VMRMapping};
use crate::mm::zero_user_mem;
use crate::mm::{USER_MEM_END, mmap_user};
use crate::task::{TaskExitStatus, create_user_task, finish_user_task, schedule, terminate};
use crate::types::PAGE_SIZE;
use crate::utils::align_up;
use alloc::boxed::Box;
use alloc::sync::Arc;
use elf::{Elf64File, Elf64PhdrFlags};

use alloc::string::String;

#[derive(Debug)]
pub struct UserExecInfo {
    binary: String,
}

impl UserExecInfo {
    pub fn new(binary: String) -> Self {
        Self { binary }
    }
}

fn convert_elf_phdr_flags(flags: Elf64PhdrFlags) -> VMFileMappingFlags {
    let mut vm_flags = VMFileMappingFlags::Fixed;

    if flags.contains(Elf64PhdrFlags::WRITE) {
        vm_flags |= VMFileMappingFlags::Write | VMFileMappingFlags::Private;
    }

    if flags.contains(Elf64PhdrFlags::EXECUTE) {
        vm_flags |= VMFileMappingFlags::Execute;
    }

    vm_flags
}

/// Returns the name of the binary file without preceeding directories. This is
/// used as the official task name.
fn task_name(binary: &str) -> &str {
    let mut items = binary.split('/').filter(|x| !x.is_empty());
    match items.nth_back(0) {
        Some(p) => p,
        None => "unknown",
    }
}

/// Loads and executes an user-mode ELF binary into the current tasks address
/// space.
///
/// # Arguments
///
/// * info: Instance of [`UserExecInfo`] describing the user-mode task.
///
/// # Returns
///
/// [`Ok(TaskPointer)`] on success, [`Err(SvsmError)`] on failure.
pub fn exec(info: UserExecInfo) -> Result<u64, SvsmError> {
    let fh = open_read(&info.binary)?;
    let task = current_task();
    let binary = map_binary(&task, &fh)?;
    let elf = prepare_elf(&binary, fh.size())?;
    load_elf(&fh, &elf)
}

/// Maps the whole file `fh` into the kernel address space of `task`, to parse
/// the binary in it before loading it.
fn map_binary<'a>(task: &'a Task, fh: &FileHandle) -> Result<VMRMapping<&'a VMR>, SvsmError> {
    // An empty file cannot be mapped.
    if fh.size() == 0 {
        return Err(SvsmError::Elf(elf::ElfError::FileTooShort));
    }
    task.mmap_kernel_guard(
        VirtAddr::new(0),
        Some(fh),
        0,
        fh.size(),
        VMFileMappingFlags::Read,
    )
}

/// An ELF binary that was parsed and can be loaded.
struct PreparedElf<'a> {
    elf: Elf64File<'a>,
    virt_base: u64,
    entry: u64,
}

/// Parses the first `len` bytes of a mapped ELF binary and computes its load
/// base and entry point, for [`load_elf()`] to map it.
///
/// # Arguments
///
/// * binary: Mapping of the ELF file, from [`map_binary()`].
/// * len: Size of the ELF file, which may be smaller than the mapping.
///
/// # Returns
///
/// The parsed binary on success, [`Err(SvsmError)`] on failure.
fn prepare_elf<'a>(binary: &'a VMRMapping<&VMR>, len: usize) -> Result<PreparedElf<'a>, SvsmError> {
    if len > binary.size() {
        return Err(SvsmError::Mem);
    }
    // SAFETY: the mapping covers `binary.size()` bytes, which are at least
    // `len`, and the returned slice borrows `binary`, so the mapping lives as
    // long as the slice.
    let buf = unsafe { binary.to_slice::<u8>(len) };
    let elf = Elf64File::read(buf).map_err(SvsmError::Elf)?;

    let alloc_info = elf.image_load_vaddr_alloc_info();
    let virt_base = alloc_info.range.vaddr_begin;
    let entry = elf.get_entry(virt_base);

    Ok(PreparedElf {
        elf,
        virt_base,
        entry,
    })
}

/// Loads a parsed user-mode ELF binary into the current tasks address space
/// and sets up the task stack.
///
/// # Arguments
///
/// * fh: Handle of the ELF file.
/// * prep: The binary, parsed with [`prepare_elf()`] from the same file.
///
/// # Returns
///
/// The entry point of the binary on success, [`Err(SvsmError)`] on failure.
fn load_elf(fh: &FileHandle, prep: &PreparedElf<'_>) -> Result<u64, SvsmError> {
    for seg in prep.elf.image_load_segment_iter(prep.virt_base) {
        let virt_start = VirtAddr::from(seg.vaddr_range.vaddr_begin);
        let virt_end = VirtAddr::from(seg.vaddr_range.vaddr_end);
        let file_offset = seg.file_range.offset_begin;
        let mem_size = virt_end - virt_start;
        let file_size = seg.file_range.offset_end - seg.file_range.offset_begin;
        let flags = convert_elf_phdr_flags(seg.flags);

        // Handle unaligned VirtAddr and Offset
        let map_start = virt_start.page_align();
        let mem_map_size = mem_size + virt_start.page_offset();

        if file_size == 0 {
            // No file backing - Map the segment with anonymous memory
            mmap_user(map_start, None, 0, mem_map_size, flags)?;
            continue;
        }

        if file_size > mem_size {
            return Err(SvsmError::Elf(elf::ElfError::InvalidFileRange));
        }

        let page_offset = virt_start.page_offset();
        if file_offset % PAGE_SIZE != page_offset {
            return Err(SvsmError::Elf(elf::ElfError::UnalignedSegmentAddress));
        }

        let map_offset = file_offset - page_offset;
        let file_map_size = file_size + page_offset;
        mmap_user(map_start, Some(fh), map_offset, file_map_size, flags)?;

        let file_map_size_aligned = align_up(file_map_size, PAGE_SIZE);
        let zero_end = file_map_size_aligned.min(mem_map_size);

        // Zero the part of the last file-backed page covered by p_memsz but not
        // by p_filesz.  mmap_user() maps whole pages, so this would otherwise
        // expose bytes following the segment in the ELF file.
        if zero_end > file_map_size && seg.flags.contains(Elf64PhdrFlags::WRITE) {
            zero_user_mem(map_start + file_map_size, zero_end - file_map_size)?;
        }

        if file_map_size_aligned < mem_map_size {
            let remaining_len = mem_map_size - file_map_size_aligned;
            mmap_user(
                map_start + file_map_size_aligned,
                None,
                0,
                remaining_len,
                flags,
            )?;
        }
    }

    // Setup 64k of task stack
    let user_stack_size: usize = 64 * 1024;
    let stack_flags: VMFileMappingFlags = VMFileMappingFlags::Fixed | VMFileMappingFlags::Write;
    let stack_addr = USER_MEM_END - user_stack_size;
    mmap_user(stack_addr, None, 0, user_stack_size, stack_flags)?;

    Ok(prep.entry)
}

/// How [`exec_current()`] failed.
enum ExecError {
    /// The old program is intact and gets the error.
    Recoverable(SvsmError),
    /// The old program was already removed. The error has been logged.
    Fatal,
}

/// Replaces the program of the current task with a user-mode ELF binary.
/// The task keeps its other resources, like its objects.
///
/// Only a task with a single user thread is supported.
///
/// # Arguments
///
/// * ctxt: The exception context of the current task, which is prepared for
///   entering the new program on success.
/// * path: Path of the binary, relative to the root directory of the task.
///
/// # Returns
///
/// `Ok(())` on success, [`Err(SvsmError)`] if the binary cannot be executed.
/// The old program continues in that case.
pub fn exec_current(ctxt: &mut X86ExceptionContext, path: String) -> Result<(), SvsmError> {
    match replace_program(ctxt, path) {
        Ok(()) => Ok(()),
        Err(ExecError::Recoverable(err)) => Err(err),
        // replace_program() has returned, so everything it used is freed
        // and terminate(), which does not return, leaks nothing.
        Err(ExecError::Fatal) => terminate(Some(TaskExitStatus::Exception)),
    }
}

/// Does the work of [`exec_current()`].
fn replace_program(ctxt: &mut X86ExceptionContext, path: String) -> Result<(), ExecError> {
    let task = current_task();
    let fh = open_root(task.rootdir(), &path, true, false).map_err(ExecError::Recoverable)?;
    let binary = map_binary(&task, &fh).map_err(ExecError::Recoverable)?;
    let elf = prepare_elf(&binary, fh.size()).map_err(ExecError::Recoverable)?;

    // The old program cannot be resumed after this point.
    let entry = task
        .munmap_user_all()
        .and_then(|()| load_elf(&fh, &elf))
        .map_err(|err| {
            log::error!("Failed to load ELF binary {path}: {err:?}");
            ExecError::Fatal
        })?;

    task.reset_fpu_state();
    init_user_context(ctxt, entry);
    Ok(())
}

/// Starts a new task and sets it up for loading and executing a user-mode
/// binary.
///
/// # Arguments
///
/// * binary: Path to file in the file-system
/// * root: Root directory associated with the new task
///
/// # Returns
///
/// [`Ok(TaskPointer)`] on success, [`Err(SvsmError)`] on failure.
pub fn exec_user<S: Into<String>>(
    binary: S,
    root: Arc<dyn Directory>,
) -> Result<TaskPointer, SvsmError> {
    let info = Box::new(UserExecInfo::new(binary.into()));
    let name = Arc::from(task_name(&info.binary));
    let new_task = create_user_task(info, root, name)?;

    finish_user_task(new_task.clone());
    schedule();

    Ok(new_task)
}
