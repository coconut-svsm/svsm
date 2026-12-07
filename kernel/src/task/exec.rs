// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;

use super::initstack::{AT_RANDOM_SIZE, InitialStack};
use super::tasks::init_user_context;
use super::{Task, TaskPointer};
use crate::address::{Address, VirtAddr};
use crate::cpu::X86ExceptionContext;
use crate::cpu::percpu::current_task;
use crate::crypto::get_svsm_rng;
use crate::error::SvsmError;
use crate::fs::{DenyWrite, Directory, FileHandle, open_read, open_root};
use crate::mm::vm::{VMFileMappingFlags, VMR, VMRMapping};
use crate::mm::{USER_MEM_END, USER_MEM_START, copy_to_user, mmap_user, zero_user_mem};
use crate::task::{TaskExitStatus, create_user_task, finish_user_task, schedule, terminate};
use crate::types::PAGE_SIZE;
use crate::utils::align_up;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use cocoon_tpm_crypto::{EmptyCryptoIoSlices, rng::RngCore};
use cocoon_tpm_utils_common::io_slices::{self, IoSlicesIterCommon as _};
use elf::{Elf64File, Elf64Phdr, Elf64PhdrFlags};
use syscall::{
    AT_EGID, AT_ENTRY, AT_EUID, AT_GID, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_SECURE, AT_UID,
};
use zerocopy::IntoBytes;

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

/// Size of the stack of a user task
const USER_STACK_SIZE: usize = 64 * 1024;

/// Most bytes the arguments and the environment of a program may take on its
/// initial stack, a quarter of the stack.
pub const ARG_MAX: usize = USER_STACK_SIZE / 4;

/// Returns the bytes that `AT_RANDOM` points to, which a C library uses for
/// its stack canary and pointer guards.
fn at_random_bytes() -> Result<[u8; AT_RANDOM_SIZE], SvsmError> {
    let mut bytes = [0u8; AT_RANDOM_SIZE];
    let mut rng = get_svsm_rng().map_err(|e| {
        log::error!("Failed to get an RNG for AT_RANDOM: {e:?}");
        SvsmError::Mem
    })?;
    rng.generate::<_, EmptyCryptoIoSlices>(
        io_slices::SingletonIoSliceMut::new(&mut bytes).map_infallible_err(),
        None,
    )
    .map_err(|e| {
        log::error!("Failed to generate AT_RANDOM: {e:?}");
        SvsmError::Mem
    })?;
    Ok(bytes)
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
/// The entry point and the initial stack pointer on success,
/// [`Err(SvsmError)`] on failure.
pub fn exec(info: UserExecInfo) -> Result<(u64, VirtAddr), SvsmError> {
    let fh = open_read(&info.binary)?;
    let exe = fh.deny_write()?;
    let task = current_task();
    let binary = map_binary(&task, &fh)?;
    let path = info.binary.as_bytes();
    let elf = prepare_elf(&binary, fh.size(), path, &[path], &[])?;
    let start = load_elf(&fh, &elf)?;
    task.set_exe(Some(exe));
    Ok(start)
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
    stack: InitialStack,
}

/// Parses the first `len` bytes of a mapped ELF binary, computes its load
/// base and entry point, and lays out its initial stack with the arguments,
/// the environment and the auxiliary vector, for [`load_elf()`] to map it.
///
/// # Arguments
///
/// * binary: Mapping of the ELF file, from [`map_binary()`].
/// * len: Size of the ELF file, which may be smaller than the mapping.
/// * path: Path of the binary, as passed to the program.
/// * argv: Arguments of the program.
/// * envp: Environment of the program.
///
/// # Returns
///
/// The parsed binary on success, [`Err(SvsmError)`] on failure.
fn prepare_elf<'a>(
    binary: &'a VMRMapping<&VMR>,
    len: usize,
    path: &[u8],
    argv: &[&[u8]],
    envp: &[&[u8]],
) -> Result<PreparedElf<'a>, SvsmError> {
    if len > binary.size() {
        return Err(SvsmError::Mem);
    }
    // SAFETY: the mapping covers `binary.size()` bytes, which are at least
    // `len`, and the returned slice borrows `binary`, so the mapping lives as
    // long as the slice.
    let buf = unsafe { binary.to_slice::<u8>(len) };
    let elf = Elf64File::read(buf).map_err(SvsmError::Elf)?;

    // The SVSM has no dynamic linker, so a program that needs one cannot
    // run. Linux would load the interpreter instead.
    if (0..elf.elf_hdr.e_phnum).any(|i| elf.read_phdr(i).p_type == Elf64Phdr::PT_INTERP) {
        return Err(SvsmError::Elf(elf::ElfError::UnsupportedInterpreter));
    }

    let alloc_info = elf.image_load_vaddr_alloc_info();
    let virt_base = alloc_info.range.vaddr_begin;
    let entry = elf.get_entry(virt_base);
    // Returning to user mode at a non-canonical address faults in the kernel,
    // so refuse an entry point outside of user memory before the old program
    // is removed. VirtAddr::from() would make a non-canonical address
    // canonical, so it is compared with the original value too.
    let entry_addr = VirtAddr::from(entry);
    if u64::from(entry_addr) != entry || !(USER_MEM_START..USER_MEM_END).contains(&entry_addr) {
        return Err(SvsmError::Elf(elf::ElfError::InvalidAddressRange));
    }

    let mut aux = Vec::new();
    // Like Linux, there are no program headers for the program to find if no
    // segment loads them.
    if let Some(phdrs) = elf.phdrs_vaddr(virt_base) {
        aux.extend_from_slice(&[
            (AT_PHDR, phdrs),
            (AT_PHENT, u64::from(elf.elf_hdr.e_phentsize)),
            (AT_PHNUM, u64::from(elf.elf_hdr.e_phnum)),
        ]);
    }
    aux.extend_from_slice(&[
        (AT_PAGESZ, PAGE_SIZE as u64),
        (AT_ENTRY, entry),
        (AT_UID, 0),
        (AT_EUID, 0),
        (AT_GID, 0),
        (AT_EGID, 0),
        (AT_SECURE, 0),
    ]);

    let stack = InitialStack::new(
        USER_MEM_END,
        ARG_MAX,
        argv,
        envp,
        path,
        &aux,
        &at_random_bytes()?,
    )?;

    Ok(PreparedElf {
        elf,
        virt_base,
        entry,
        stack,
    })
}

/// Loads a parsed user-mode ELF binary into the current tasks address space
/// and sets up the task stack with the initial stack of the binary.
///
/// # Arguments
///
/// * fh: Handle of the ELF file.
/// * prep: The binary, parsed with [`prepare_elf()`] from the same file.
///
/// # Returns
///
/// The entry point and the initial stack pointer on success,
/// [`Err(SvsmError)`] on failure.
fn load_elf(fh: &FileHandle, prep: &PreparedElf<'_>) -> Result<(u64, VirtAddr), SvsmError> {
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

    let stack_flags: VMFileMappingFlags = VMFileMappingFlags::Fixed | VMFileMappingFlags::Write;
    let stack_addr = USER_MEM_END - USER_STACK_SIZE;
    mmap_user(stack_addr, None, 0, USER_STACK_SIZE, stack_flags)?;

    // The stack is new and zeroed, so the padding between the two parts is
    // already zero.
    let stack = &prep.stack;
    copy_to_user(stack.words.as_bytes(), stack.sp)?;
    copy_to_user(&stack.data, stack.data_addr)?;

    Ok((prep.entry, stack.sp))
}

/// A binary opened with [`open_exec()`], which cannot be written while it
/// exists.
#[derive(Debug)]
pub struct ExecFile {
    fh: FileHandle,
    exe: DenyWrite,
}

/// Opens a binary to execute it in the current task, before the arguments of
/// `execve()` are read.
///
/// # Arguments
///
/// * path: Path of the binary, relative to the root directory of the task.
///
/// # Returns
///
/// The binary on success. [`crate::fs::FsError::IsDir`] for a directory and
/// [`crate::fs::FsError::TextBusy`] for a file that is open for writing.
pub fn open_exec(path: &str) -> Result<ExecFile, SvsmError> {
    let fh = open_root(current_task().rootdir(), path, true, false)?;
    let exe = fh.deny_write()?;
    Ok(ExecFile { fh, exe })
}

/// How [`exec_current()`] failed.
enum ExecError {
    /// The old program is intact and gets the error.
    Recoverable(SvsmError),
    /// The old program was already removed. The error has been logged.
    Fatal,
}

/// Replaces the program of the current task with a user-mode ELF binary.
/// The task keeps its other resources, like its objects. The FS base and the
/// FPU state are reset, and the task is named after the binary, like for a
/// new task.
///
/// Only a task with a single user thread is supported.
///
/// # Arguments
///
/// * ctxt: The exception context of the current task, which is prepared for
///   entering the new program on success.
/// * file: The binary, opened with [`open_exec()`].
/// * path: Path of the binary, as passed to the program.
/// * argv: Arguments of the program.
/// * envp: Environment of the program.
///
/// # Returns
///
/// `Ok(())` on success, [`Err(SvsmError)`] if the binary cannot be executed.
/// The old program continues in that case.
pub fn exec_current(
    ctxt: &mut X86ExceptionContext,
    file: ExecFile,
    path: String,
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
) -> Result<(), SvsmError> {
    match replace_program(ctxt, file, path, argv, envp) {
        Ok(()) => Ok(()),
        Err(ExecError::Recoverable(err)) => Err(err),
        // replace_program() has returned, so everything it used is freed
        // and terminate(), which does not return, leaks nothing.
        Err(ExecError::Fatal) => terminate(Some(TaskExitStatus::Exception)),
    }
}

/// Does the work of [`exec_current()`].
fn replace_program(
    ctxt: &mut X86ExceptionContext,
    file: ExecFile,
    path: String,
    argv: Vec<Vec<u8>>,
    envp: Vec<Vec<u8>>,
) -> Result<(), ExecError> {
    let task = current_task();
    let binary = map_binary(&task, &file.fh).map_err(ExecError::Recoverable)?;
    let argv: Vec<&[u8]> = argv.iter().map(Vec::as_slice).collect();
    let envp: Vec<&[u8]> = envp.iter().map(Vec::as_slice).collect();
    let elf = prepare_elf(&binary, file.fh.size(), path.as_bytes(), &argv, &envp)
        .map_err(ExecError::Recoverable)?;

    // The old program cannot be resumed after this point.
    let (entry, sp) = task
        .munmap_user_all()
        .and_then(|()| load_elf(&file.fh, &elf))
        .and_then(|start| {
            // The new program starts without a thread pointer.
            task.set_fs_base(VirtAddr::null())?;
            Ok(start)
        })
        .map_err(|err| {
            log::error!("Failed to load ELF binary {path}: {err:?}");
            ExecError::Fatal
        })?;

    // This allows writing the binary of the old program again.
    task.set_exe(Some(file.exe));
    task.set_task_name(Arc::from(task_name(&path)));
    task.reset_fpu_state();
    init_user_context(ctxt, entry, sp);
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
