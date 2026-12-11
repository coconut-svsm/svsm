// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Roy Hopkins <rhopkins@suse.de>

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::Arc;
use core::fmt;
use core::mem::offset_of;
use core::mem::size_of;
use core::num::NonZeroUsize;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::Ordering;

use crate::address::{Address, VirtAddr};
use crate::cpu::IrqGuard;
use crate::cpu::ShadowStackInit;
use crate::cpu::features::{Feature, cpu_has_feat};
use crate::cpu::fsbase::FsState;
use crate::cpu::idt::svsm::{default_return, thread_entry_asm};
use crate::cpu::irq_state::EFLAGS_IF;
use crate::cpu::irqs_enable;
use crate::cpu::irqs_enabled;
use crate::cpu::percpu::{PerCpu, current_task};
use crate::cpu::shadow_stack::init_shadow_stack;
use crate::cpu::sse::xsave_area_size;
use crate::cpu::sse::{init_xsave_area, sse_restore_context};
use crate::cpu::tlb::flush_tlb_pcid_sync;
use crate::cpu::{X86ExceptionContext, X86GeneralRegs, X86InterruptFrame};
use crate::error::SvsmError;
use crate::fs::{
    DenyWrite, Directory, FileHandle, LogFile, log_file_open, opendir, stdin_open, stdout_open,
};
use crate::locking::SpinLockIrqSafe;
use crate::locking::{RWLock, SpinLock};
use crate::mm::pagetable::{PTEntryFlags, PageTable, new_pgtable};
use crate::mm::vm::{Mapping, VMFileMappingFlags, VMKernelStack, VMR, VMRMapping};
use crate::mm::{
    PageBox, SVSM_PERTASK_BASE, SVSM_PERTASK_END, USER_MEM_END, USER_MEM_START,
    mappings::create_anon_mapping, mappings::create_file_mapping,
};
use crate::syscall::{Obj, ObjError, ObjHandle};
use crate::types::{SVSM_USER_CPL, SVSM_USER_CS, SVSM_USER_DS};
use crate::utils::{MemoryRegion, is_aligned};
use intrusive_collections::{LinkedList, LinkedListAtomicLink, intrusive_adapter};
use syscall::{STDERR_FILENO, STDIN_FILENO, STDOUT_FILENO};

use super::exec::exec;
use super::pcid::{TaskPcid, pcid_supported};
use super::schedule::complete_task_switch;
use super::schedule::terminate;
use super::task_mm::TaskMM;
use super::{UserExecInfo, WaitQueue};

pub const INITIAL_TASK_ID: u32 = 1;
pub const EFLAGS_INIT: usize = 2;

/// This trait is used to describe a type that can be used as the start
/// parameter for a kernel thread.  The thread start path requires that all
/// start paremeters be able to fit into a single register, which constrains
/// them to `usize`.  Other types can be used as long as there is an
/// appropriate mechanism to covert those types to and from the `usize` that
/// must be passed via the parameter register.  This trait defines such a
/// conversion mechanism.
///
/// # Safety
///
/// Implementations of this thread must ensure that the `to_usize` and
/// `from_usize` methods correctly preserve the safety of the parameter as it
/// transitions from its native type to and from a temporary `usize`
/// representation.
pub unsafe trait KernelThreadStartParameter {
    fn to_usize(parameter: Self) -> usize;

    /// # Safety
    /// This function must only be called with a `usize` parameter that was
    /// previously returned from a call to `to_usize()`.
    unsafe fn from_usize(parameter: usize) -> Self;
}

// SAFETY: types that implement `From` for conversions to and from `usize` are
// trivially convertible to and from `usize` and thus will always preserve
// safety of the parameter during conversion.
unsafe impl<T> KernelThreadStartParameter for T
where
    T: From<usize>,
    usize: From<T>,
{
    fn to_usize(parameter: Self) -> usize {
        usize::from(parameter)
    }

    unsafe fn from_usize(parameter: usize) -> Self {
        Self::from(parameter)
    }
}

#[derive(Debug)]
pub struct KernelThreadStartInfo {
    entry: usize,
    start_parameter: usize,
    start_routine: usize,
}

impl KernelThreadStartInfo {
    pub fn new<T: KernelThreadStartParameter>(entry: fn(T), start_parameter: T) -> Self {
        Self {
            entry: entry as usize,
            start_parameter: T::to_usize(start_parameter),
            start_routine: run_kernel_task::<T> as *const () as usize,
        }
    }

    /// # Safety
    /// The caller is required to provide a start parameter that is appropriate
    /// to the entry point according to the safety requirements of the entry
    /// point.
    pub unsafe fn new_unsafe(entry: unsafe fn(usize), start_parameter: usize) -> Self {
        Self {
            entry: entry as usize,
            start_parameter,
            start_routine: run_kernel_task::<usize> as *const () as usize,
        }
    }
}

#[derive(Debug)]
enum ThreadStartInfo {
    Kernel(KernelThreadStartInfo),
    User(*const UserExecInfo),
}

#[derive(PartialEq, Debug, Copy, Clone, Default)]
#[repr(u32)]
pub enum TaskState {
    #[default]
    PENDING,
    RUNNING,
    BLOCKED,
    TERMINATED,
}

impl From<u32> for TaskState {
    fn from(v: u32) -> Self {
        match v {
            x if x == Self::RUNNING as u32 => Self::RUNNING,
            x if x == Self::BLOCKED as u32 => Self::BLOCKED,
            x if x == Self::TERMINATED as u32 => Self::TERMINATED,
            _ => Self::PENDING,
        }
    }
}

impl From<TaskState> for u32 {
    fn from(s: TaskState) -> u32 {
        s as u32
    }
}

#[derive(PartialEq, Debug, Copy, Clone)]
pub enum TaskExitStatus {
    /// Task called sys_exit(code).
    Exited(u8),
    /// Task was killed by an x86 exception.
    Exception,
}

impl From<u32> for TaskExitStatus {
    fn from(v: u32) -> Self {
        let (code, exception) = ((v >> 16) as u8, (v & 0xFFFF) as u16);
        if exception != 0 {
            Self::Exception
        } else {
            Self::Exited(code)
        }
    }
}

impl From<TaskExitStatus> for u32 {
    fn from(s: TaskExitStatus) -> u32 {
        match s {
            TaskExitStatus::Exited(code) => (code as u32) << 16,
            TaskExitStatus::Exception => 1,
        }
    }
}

impl Default for TaskExitStatus {
    fn default() -> Self {
        Self::Exited(0)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum TaskError {
    // Attempt to close or to retrieve the exit status of a non-terminated task
    NotTerminated,
    // A closed task could not be removed from the task list
    CloseFailed,
    // The arguments and the environment of a program do not fit on its stack
    ArgListTooLong,
}

impl From<TaskError> for SvsmError {
    fn from(e: TaskError) -> Self {
        Self::Task(e)
    }
}

pub const TASK_FLAG_SHARE_PT: u16 = 0x01;

#[derive(Debug, Default)]
struct TaskIDAllocator {
    next_id: AtomicU32,
}

impl TaskIDAllocator {
    const fn new() -> Self {
        Self {
            next_id: AtomicU32::new(INITIAL_TASK_ID + 1),
        }
    }

    fn next_id(&self) -> u32 {
        let mut id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // Reserve IDs of 0 and 1
        while (id == 0_u32) || (id == INITIAL_TASK_ID) {
            id = self.next_id.fetch_add(1, Ordering::Relaxed);
        }
        id
    }
}

static TASK_ID_ALLOCATOR: TaskIDAllocator = TaskIDAllocator::new();

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct X86TaskSwitchRegs {
    // The context switch structure only needs to allocate enough space for
    // callee-save registers and any registers that are used as argument
    // registers for task start routines (such as for run_kernel_task).
    //
    // Argument registers come first.
    pub rsi: usize,
    pub rdx: usize,
    pub rcx: usize,

    // Callee-save registers come next.
    pub r12: usize,
    pub r13: usize,
    pub r14: usize,
    pub r15: usize,
    pub rbx: usize,
    pub rbp: usize,
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
pub struct TaskContext {
    pub regs: X86TaskSwitchRegs,
    pub ret_addr: u64,
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct KernelTaskContext {
    pub task_context: TaskContext,
    pub thread_routine: u64,
    pub exit_addr: u64,
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct UserTaskContext {
    pub task_context: TaskContext,
    pub thread_routine: u64,
    pub exit_addr: u64,
    pub excp_context: X86ExceptionContext,
}

// To ensure stack frames are 16b-aligned, ret_addr must be 16b-aligned
// so that (%rsp + 8) is 16b-aligned after the ret instruction in
// switch_context
const _: () = assert!(
    ((size_of::<KernelTaskContext>() - offset_of!(KernelTaskContext, task_context.ret_addr)) % 16)
        - 8
        == 0
);
const _: () = assert!(
    ((size_of::<UserTaskContext>() - offset_of!(UserTaskContext, task_context.ret_addr)) % 16) - 8
        == 0
);

#[repr(C)]
struct TaskSchedState {
    /// Whether this is an idle task
    idle_task: AtomicBool,

    /// Whether this task is currently active on any CPU
    active: AtomicBool,

    /// Current state of the task
    state: AtomicU32,

    /// CPU this task is currently assigned to
    cpu_index: AtomicUsize,
}

impl TaskSchedState {
    fn new(cpu_index: usize) -> Self {
        Self {
            idle_task: AtomicBool::new(false),
            active: AtomicBool::new(false),
            state: AtomicU32::new(TaskState::PENDING.into()),
            cpu_index: AtomicUsize::new(cpu_index),
        }
    }

    fn panic_on_idle(&self, msg: &str) -> &Self {
        if self.idle_task.load(Ordering::Relaxed) {
            panic!("{}", msg);
        }
        self
    }

    fn set_active(&self) {
        if self.active.swap(true, Ordering::Release) {
            panic!("attempted switch to an active task");
        }
    }

    fn set_state(&self, state: TaskState) {
        self.state.store(state.into(), Ordering::Release);
    }

    fn get_state(&self) -> TaskState {
        self.state.load(Ordering::Acquire).into()
    }
}

pub struct Task {
    pub rsp: u64,

    pub ssp: VirtAddr,

    /// XSave area
    pub xsa: PageBox<[u8]>,

    pub stack_bounds: MemoryRegion<VirtAddr>,

    pub shadow_stack_base: VirtAddr,

    /// Task kernel stack mapping
    _kernel_stack: VMRMapping<Arc<TaskMM>>,

    /// Task shadow stack mapping
    _shadow_stack: Option<VMRMapping<Arc<TaskMM>>>,

    /// Task memory management state
    mm: Arc<TaskMM>,

    /// PCID tagging this task's page-table root. Declared before
    /// `page_table` so `Drop` INVPCID runs before the page-table pages are
    /// freed; otherwise a reused PCID can keep a stale self-map and
    /// `virt_to_phys` panics on a live kernel address.
    pcid: Option<TaskPcid>,

    /// Page table that is loaded when the task is scheduled.
    pub page_table: RWLock<PageBox<PageTable>>,

    /// State relevant for scheduler
    sched_state: TaskSchedState,

    /// User-visible name of task
    name: RWLock<Arc<str>>,

    /// ID of the task
    id: u32,

    /// Root directory for this task
    rootdir: Arc<dyn Directory>,

    /// Link to global task list
    list_link: LinkedListAtomicLink,

    /// Link to scheduler run queue
    runlist_link: LinkedListAtomicLink,

    /// Link to wait queue
    waitlist_link: LinkedListAtomicLink,

    /// Objects shared among threads within the same process, detached when
    /// the task terminates.
    objs: RWLock<Option<ObjTable>>,

    /// The log the kernel writes its messages for this task to. It is also
    /// the standard output and error of the task, but user mode can close
    /// those descriptors or use them for other files.
    log: Arc<dyn Obj>,

    /// The file behind `log`, which prefixes the lines with the task name.
    log_file: Arc<LogFile>,

    /// Queue of tasks waiting for completion of this task.
    wait_queue: SpinLockIrqSafe<WaitQueue>,

    /// Exit status of the task
    exit_status: AtomicU32,

    /// Keeps the binary of the user program the task runs from being written
    exe: SpinLock<Option<DenyWrite>>,

    /// The FS selector and base of the task
    fs: SpinLock<FsState>,
}

// Expose the offsets of critical task fields to assembly.
pub const TASK_ACTIVE_OFFSET: usize =
    offset_of!(Task, sched_state) + offset_of!(TaskSchedState, active);
pub const TASK_CUR_CPU_OFFSET: usize =
    offset_of!(Task, sched_state) + offset_of!(TaskSchedState, cpu_index);

// SAFETY: Send + Sync is required for Arc<Task> to implement Send. All members
// of  `Task` are Send + Sync except for the intrusive_collection links, which
// are only Send. The only access to these is via the intrusive_adapter!
// generated code which does not use them concurrently across threads.  The
// kernal address cell is also not Sync, but this is only populated during
// task creation, and can safely be accessed by multiple threads once it has
// been populated.
unsafe impl Sync for Task {}

pub type TaskPointer = Arc<Task>;

/// The objects of a task, which its threads share.
type ObjTable = Arc<RWLock<BTreeMap<ObjHandle, Arc<dyn Obj>>>>;

intrusive_adapter!(pub TaskRunListAdapter = TaskPointer: Task { runlist_link => LinkedListAtomicLink });
intrusive_adapter!(pub TaskListAdapter = TaskPointer: Task { list_link => LinkedListAtomicLink });
intrusive_adapter!(pub TaskWaitListAdapter = TaskPointer: Task { waitlist_link => LinkedListAtomicLink });

impl PartialEq for Task {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self, other)
    }
}

impl fmt::Debug for Task {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Task")
            .field("rsp", &self.rsp)
            .field("state", &self.sched_state.get_state())
            .field("id", &self.id)
            .finish()
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        // A task must be inactive to be terminated.  Otherwise, its stack
        // might be freed while it is actively executing.
        assert!(!self.sched_state.active.load(Ordering::Relaxed));
        // Check that the task state is correct and that interrupts are
        // enabled.  These don't affect memory safety so they are debug-only,
        // but they are good sanity checks on the scheduler.
        debug_assert!(self.is_terminated() || self.is_pending());
        debug_assert!(irqs_enabled());

        // Shoot down this task's PCID *before* removing it from the VMR set
        // and before `_kernel_stack` / `_shadow_stack` drop.
        //
        // `Drop` field order unmaps the stacks next. If the id is already gone
        // from `PcidSet`, that unmap sees an empty set and only INVLPG's the
        // *current* CR3 PCID — not this task's. Stack pages can then be reused
        // while other CPUs still hold VA→PA tags for the dying PCID. A later
        // task that reuses the id and migrates with CR3[63]=1 can restore its
        // stack through those stale tags and `ret` to NULL (multi-waiter RIP 0).
        //
        // Overflow tasks use reserved PCID 0 with no `TaskPcid`, so they never
        // flush in `TaskPcid::drop`; flush 0 here explicitly.
        if let Some(ref pcid) = self.pcid {
            let id = pcid.pcid();
            flush_tlb_pcid_sync(id);
            self.mm.remove_pcid(id);
        } else if pcid_supported() {
            flush_tlb_pcid_sync(0);
            self.mm.remove_pcid(0);
        }
    }
}

struct CreateTaskArguments {
    // The thread start information.
    start_info: ThreadStartInfo,

    // The name of the task.
    name: Arc<str>,

    // For a user task, supplies the `VMR` that will represent the user-mode
    // address space.
    vm_user_range: Option<VMR>,

    // The root directory that will be associated with this task.
    rootdir: Arc<dyn Directory>,

    // Share state with another task (aka create a thread)
    thread_of: Option<TaskPointer>,
}

impl Task {
    fn create_common(cpu: &PerCpu, args: CreateTaskArguments) -> Result<TaskPointer, SvsmError> {
        let mut pgtable = new_pgtable()?;

        cpu.populate_page_table(&mut pgtable);

        let (task_mm, objtree) = {
            if let Some(ref parent_thread) = args.thread_of {
                (parent_thread.mm.clone(), parent_thread.obj_table()?)
            } else {
                (
                    Arc::new(TaskMM::create(args.vm_user_range)?),
                    Arc::new(RWLock::new(BTreeMap::new())),
                )
            }
        };

        // One PCID per page-table root. Threads share TaskMM/VMRs but not the
        // root or self-map; tagging both with the same PCID would let CR3[63]
        // retain a stale self-map across switches. If PCIDs are exhausted,
        // fall back to reserved PCID 0 (CR3[63]=0) so creation still succeeds
        // and still register that tag for VMR shootdowns — otherwise unmaps
        // would skip INVPCID for the overflow task's TLB entries.
        let pcid = if pcid_supported() {
            match TaskPcid::new() {
                Ok(p) => {
                    task_mm.append_pcid(p.pcid());
                    Some(p)
                }
                Err(_) => {
                    task_mm.append_pcid(0);
                    None
                }
            }
        } else {
            None
        };

        // The threads of a process share the log of the process.
        let (log, log_file) = match args.thread_of {
            Some(ref parent_thread) => (parent_thread.log.clone(), parent_thread.log_file.clone()),
            None => {
                let log_file = log_file_open(if &*args.name == "idle" {
                    "SVSM"
                } else {
                    &args.name
                });
                (stdout_open(&log_file), log_file)
            }
        };

        let xsa = Self::allocate_xsave_area();
        let xsa_addr = u64::from(xsa.vaddr()) as usize;

        // Determine which kernel-mode entry/exit routines will be used for
        // this task.
        let entry_return = thread_entry_asm as *const () as usize;
        let (exit_return, iret_frame) = match args.start_info {
            ThreadStartInfo::User(_) => (default_return as *const () as usize, true),
            ThreadStartInfo::Kernel(_) => (task_exit as *const () as usize, false),
        };

        let mut shadow_stack_offset = VirtAddr::null();
        let mut shadow_stack_base = VirtAddr::null();
        let shadow_stack_mapping = if cpu_has_feat(Feature::CetSS) {
            // Allocate shadow stack and safe top_of_stack offset
            let shadow_stack = VMKernelStack::new_shadow()?;
            let offset = shadow_stack.top_of_stack();
            let shadow_stack_page = shadow_stack.shadow_page();

            let base_token_addr;

            // Map shadow stack into virtual address range
            let mapping = VMRMapping::new(task_mm.clone(), Arc::new(shadow_stack))?;
            let stack_base = mapping.virt_addr();

            // Initialize shadow stack
            (base_token_addr, shadow_stack_offset) = init_shadow_stack(
                &shadow_stack_page,
                stack_base + offset,
                ShadowStackInit::Normal {
                    entry_return,
                    exit_return,
                    iret_frame,
                },
            );

            if let Some(base_addr) = base_token_addr {
                shadow_stack_base = base_addr;
            }

            Some(mapping)
        } else {
            None
        };

        // Call the correct stack creation routine for this task.
        let (stack, raw_bounds, rsp_offset) = match args.start_info {
            ThreadStartInfo::User(info_ptr) => Self::allocate_utask_stack(cpu, info_ptr, xsa_addr)?,
            ThreadStartInfo::Kernel(ref info) => Self::allocate_ktask_stack(
                cpu,
                info.entry,
                info.start_routine,
                xsa_addr,
                info.start_parameter,
            )?,
        };
        let kernel_stack_mapping = VMRMapping::new(task_mm.clone(), stack)?;
        let stack_start = kernel_stack_mapping.virt_addr();

        task_mm.kernel_range().populate(&mut pgtable);

        // Remap at the per-task offset
        let bounds = MemoryRegion::new(stack_start + raw_bounds.start().into(), raw_bounds.len());
        // Stack frames should be 16b-aligned
        debug_assert!(bounds.end().is_aligned(16));

        let task = Arc::new(Task {
            rsp: bounds
                .end()
                .checked_sub(rsp_offset)
                .expect("Invalid stack offset from task stack allocator")
                .bits() as u64,
            ssp: shadow_stack_offset,
            xsa,
            stack_bounds: bounds,
            shadow_stack_base,
            _kernel_stack: kernel_stack_mapping,
            _shadow_stack: shadow_stack_mapping,
            mm: task_mm,
            pcid,
            page_table: RWLock::new(pgtable),
            sched_state: TaskSchedState::new(cpu.get_cpu_index()),
            name: RWLock::new(args.name),
            id: TASK_ID_ALLOCATOR.next_id(),
            rootdir: args.rootdir,
            list_link: LinkedListAtomicLink::default(),
            runlist_link: LinkedListAtomicLink::default(),
            waitlist_link: LinkedListAtomicLink::default(),
            objs: RWLock::new(Some(objtree)),
            log,
            log_file,
            wait_queue: SpinLockIrqSafe::new(WaitQueue::new()),
            exit_status: AtomicU32::new(TaskExitStatus::default().into()),
            exe: SpinLock::new(None),
            fs: SpinLock::new(FsState::default()),
        });

        if args.thread_of.is_none() {
            task.attach_stdout();
        }
        Ok(task)
    }

    pub fn create(
        cpu: &PerCpu,
        start_info: KernelThreadStartInfo,
        name: Arc<str>,
    ) -> Result<TaskPointer, SvsmError> {
        let create_args = CreateTaskArguments {
            start_info: ThreadStartInfo::Kernel(start_info),
            name,
            vm_user_range: None,
            rootdir: opendir("/")?,
            thread_of: None,
        };
        Self::create_common(cpu, create_args)
    }

    pub fn create_user(
        cpu: &PerCpu,
        info: Box<UserExecInfo>,
        root: Arc<dyn Directory>,
        name: Arc<str>,
    ) -> Result<TaskPointer, SvsmError> {
        let vm_user_range = VMR::new(USER_MEM_START, USER_MEM_END, PTEntryFlags::USER)?;
        // SAFETY: the user address range is fully aligned to top-level paging
        // boundaries.
        unsafe {
            vm_user_range.initialize_lazy()?;
        }

        // Destroy the Box and get the pointer to the raw data
        let info_ptr = Box::into_raw(info);

        let create_args = CreateTaskArguments {
            start_info: ThreadStartInfo::User(info_ptr),
            name,
            vm_user_range: Some(vm_user_range),
            rootdir: root,
            thread_of: None,
        };
        Self::create_common(cpu, create_args).inspect_err(|_| {
            // In error case, make sure info gets freed
            // SAFETY: info_ptr was created above from a Box and not
            // dropped in the create_common call-path.
            drop(unsafe { Box::from_raw(info_ptr) });
        })
    }

    /// Create a new thread for an existing task.
    ///
    /// # Arguments
    ///
    /// * `cpu` - Reference to the `[PerCpu]` structure of the local CPU.
    /// * `entry` - Pointer the function to run in the thread.
    /// * `start_parameter` - `usize` to pass as parameter when calling `entry`.
    /// * `name` - User-visible name of the thread.
    /// * `thread_of` - Pointer to existing task for which the new thread will
    ///   be created.
    ///
    /// # Returns
    ///
    /// `Some(TaskPointer)` with the new thread on success, `Err(SvsmError)` on failure.
    pub fn create_thread(
        cpu: &PerCpu,
        start_info: KernelThreadStartInfo,
        name: Arc<str>,
        thread: TaskPointer,
    ) -> Result<TaskPointer, SvsmError> {
        let create_args = CreateTaskArguments {
            start_info: ThreadStartInfo::Kernel(start_info),
            name,
            vm_user_range: None,
            rootdir: opendir("/")?,
            thread_of: Some(thread),
        };
        Self::create_common(cpu, create_args)
    }

    pub fn stack_bounds(&self) -> MemoryRegion<VirtAddr> {
        self.stack_bounds
    }

    pub fn get_task_name(&self) -> Arc<str> {
        self.name.lock_read().clone()
    }

    /// Sets the binary of the user program the task runs, which stays
    /// protected from writes until the task runs another one or terminates.
    pub fn set_exe(&self, exe: Option<DenyWrite>) {
        *self.exe.lock() = exe;
    }

    /// Detaches a terminating task from its objects, which are closed when
    /// the last task sharing them terminates, even if the tasks are kept.
    pub fn close_objs(&self) {
        let table = self.objs.lock_write().take();
        // Close the objects after releasing the lock.
        drop(table);
    }

    /// Returns the object table of the task, until it terminates.
    fn obj_table(&self) -> Result<ObjTable, SvsmError> {
        self.objs
            .lock_read()
            .clone()
            .ok_or(ObjError::NotFound.into())
    }

    /// Renames the task and the prefix of the lines of its log, which its
    /// threads share.
    pub fn set_task_name(&self, name: Arc<str>) {
        self.log_file.rename(&name);
        *self.name.lock_write() = name;
    }

    pub fn get_task_id(&self) -> u32 {
        self.id
    }

    /// Returns the base address of the FS segment of the running task, as
    /// user mode may have changed it by loading a selector.
    pub fn fs_base(&self) -> u64 {
        debug_assert!(core::ptr::eq(self, Arc::as_ptr(&current_task())));
        FsState::read().base()
    }

    /// Sets the base address of the FS segment of the running task, with the
    /// null selector like Linux. The context switch keeps it with the task.
    ///
    /// # Arguments
    ///
    /// * `base` - The new base, which must be a user address.
    ///
    /// # Returns
    ///
    /// `Err(SvsmError::InvalidAddress)` if `base` is not in user memory.
    pub fn set_fs_base(&self, base: VirtAddr) -> Result<(), SvsmError> {
        debug_assert!(core::ptr::eq(self, Arc::as_ptr(&current_task())));

        // The MSR faults on a non-canonical value.
        let state = FsState::with_base(base).ok_or(SvsmError::InvalidAddress)?;
        // SAFETY: a state made by with_base() has the null selector and a
        // user base, which is canonical.
        unsafe { state.load() };
        Ok(())
    }

    /// Saves the FS state of the CPU as the state of the task. Called by the
    /// context switch on the CPU that runs the task, before it switches away.
    pub(super) fn save_fs(&self) {
        *self.fs.lock() = FsState::read();
    }

    /// Loads the saved FS state of the task into the CPU. Called by the
    /// context switch before it switches to the task.
    pub(super) fn load_fs(&self) {
        // SAFETY: the state is the default one, or was read from the CPU by
        // save_fs(), so its selector can be loaded and its base is canonical.
        unsafe { self.fs.lock().load() };
    }

    pub fn rootdir(&self) -> Arc<dyn Directory> {
        self.rootdir.clone()
    }

    pub fn pcid(&self) -> Option<u16> {
        self.pcid.as_ref().map(TaskPcid::pcid)
    }

    pub fn set_task_active(&self) {
        self.sched_state.set_active();
    }

    pub fn set_task_running(&self) {
        self.sched_state.set_state(TaskState::RUNNING);
    }

    pub fn set_task_terminated(&self) -> LinkedList<TaskWaitListAdapter> {
        self.sched_state
            .panic_on_idle("Trying to terminate idle task")
            .set_state(TaskState::TERMINATED);
        self.wait_queue.lock().wakeup(true)
    }

    pub fn set_task_blocked(&self) {
        self.sched_state
            .panic_on_idle("Trying to block idle task")
            .set_state(TaskState::BLOCKED);
    }

    pub fn is_running(&self) -> bool {
        self.sched_state.get_state() == TaskState::RUNNING
    }

    pub fn is_pending(&self) -> bool {
        self.sched_state.get_state() == TaskState::PENDING
    }

    pub fn is_terminated(&self) -> bool {
        self.sched_state.get_state() == TaskState::TERMINATED
    }

    pub fn set_exit_status(&self, exit_status: TaskExitStatus) {
        assert!(
            !self.is_terminated(),
            "The exit status can only be set for a task that is not yet terminated"
        );
        // Use Relaxed order since the exit status is set before the task
        // is marked terminated with Release order
        self.exit_status
            .store(exit_status.into(), Ordering::Relaxed);
    }

    pub fn get_exit_status(&self) -> Result<TaskExitStatus, SvsmError> {
        if self.is_terminated() {
            // Use Relaxed order since the exit status is read after the task
            // state is checked with Acquire order
            Ok(self.exit_status.load(Ordering::Relaxed).into())
        } else {
            Err(TaskError::NotTerminated.into())
        }
    }

    pub fn set_idle_task(&self) {
        self.sched_state.idle_task.store(true, Ordering::Relaxed);
    }

    pub fn is_idle_task(&self) -> bool {
        self.sched_state.idle_task.load(Ordering::Relaxed)
    }

    pub fn fault(&self, vaddr: VirtAddr, write: bool) -> Result<(), SvsmError> {
        let vmr = self
            .mm
            .user_range()
            .filter(|vmr| vmr.virt_range().contains(vaddr))
            .ok_or(SvsmError::Mem)?;
        let mut pgtbl = self.page_table.lock_write();
        vmr.handle_page_fault(&mut pgtbl, vaddr, write)?;
        Ok(())
    }

    fn allocate_stack_common<T>(
        cpu: &PerCpu,
        context: &T,
    ) -> Result<(Mapping, MemoryRegion<VirtAddr>, usize), SvsmError>
    where
        T: Sized + Copy,
    {
        let stack = VMKernelStack::new()?;
        let bounds = stack.bounds(VirtAddr::from(0u64));

        let mapping = Arc::new(stack);
        let percpu_mapping = cpu.new_mapping(mapping.clone())?;

        // We need to setup a context on the stack that matches the stack layout
        // defined in switch_context below.
        let stack_tos = percpu_mapping.virt_addr() + bounds.end().bits();

        // Make space for the task termination handler
        let stack_offset = size_of::<T>();
        let stack_ptr = stack_tos
            .checked_sub(stack_offset)
            .unwrap()
            .as_mut_ptr::<T>();

        // Make sure there is room for T
        debug_assert!(
            (percpu_mapping.virt_addr() + bounds.start().bits()) <= VirtAddr::from(stack_ptr)
        );

        // 'Push' the task frame onto the stack
        //
        // SAFETY: We ensure that T can be written to valid memory.
        unsafe { stack_ptr.write(*context) };

        Ok((mapping, bounds, stack_offset))
    }

    fn allocate_ktask_stack(
        cpu: &PerCpu,
        entry: usize,
        start_routine: usize,
        xsa_addr: usize,
        start_parameter: usize,
    ) -> Result<(Mapping, MemoryRegion<VirtAddr>, usize), SvsmError> {
        let task_context = KernelTaskContext {
            task_context: TaskContext {
                regs: X86TaskSwitchRegs {
                    rsi: xsa_addr,
                    // Put these into callee-saved registers
                    r14: entry,
                    r15: start_parameter,
                    ..Default::default()
                },
                ret_addr: thread_entry_asm as *const () as u64,
            },
            thread_routine: start_routine as u64,
            exit_addr: task_exit as *const () as u64,
        };

        Self::allocate_stack_common(cpu, &task_context)
    }

    fn allocate_utask_stack(
        cpu: &PerCpu,
        info_ptr: *const UserExecInfo,
        xsa_addr: usize,
    ) -> Result<(Mapping, MemoryRegion<VirtAddr>, usize), SvsmError> {
        let task_context = UserTaskContext {
            task_context: TaskContext {
                regs: X86TaskSwitchRegs {
                    rsi: xsa_addr,          // XSAVE area addr
                    r14: info_ptr as usize, // New task launch info
                    ..Default::default()
                },
                ret_addr: thread_entry_asm as *const () as u64,
            },
            thread_routine: run_user_task as *const () as u64,
            exit_addr: VirtAddr::from(default_return as *const ())
                .bits()
                .try_into()
                .unwrap(),
            // Setup IRQ return frame.  User-mode tasks always run with
            // interrupts enabled.
            excp_context: X86ExceptionContext::default(),
        };

        Self::allocate_stack_common(cpu, &task_context)
    }

    fn allocate_xsave_area() -> PageBox<[u8]> {
        let len = xsave_area_size() as usize;
        let xsa = PageBox::<[u8]>::try_new_slice(0u8, NonZeroUsize::new(len).unwrap());
        let Ok(mut xsa) = xsa else {
            panic!("Error while allocating xsave area");
        };
        init_xsave_area(&mut xsa);
        xsa
    }

    pub fn wait_for_exit(&self) -> Option<IrqGuard> {
        let current_task = current_task();

        // Lock the wait queue before examining the current state.  This must
        // be done with interrupts disabled, since once the current task has
        // joined the wait queue and the wait queue is unlocked, the task is
        // subject to an immediate attempt to wake, and therefore the current
        // task must be descheduled as quickly as possible to prevent
        // contention on the waking CPU.
        let guard = IrqGuard::new();

        // Determine whether this task has already terminated, and only join
        // the wait queue if the task has not already terminated.  Since a task
        // is marked terminated before its wait queue is examined, this
        // sequence guarantees that a task will not block unless it is
        // guaranteed to be woken.
        let mut wait_queue = self.wait_queue.lock();
        if self.is_terminated() {
            return None;
        }

        // Join the wait queue of the target task.
        wait_queue.wait_for_event(current_task);
        drop(wait_queue);

        // Return the IRQ guard as an indication that the caller must wait.
        Some(guard)
    }

    pub fn mmap_common<'a>(
        vmr: &'a VMR,
        addr: VirtAddr,
        file: Option<&FileHandle>,
        offset: usize,
        size: usize,
        flags: VMFileMappingFlags,
    ) -> Result<VMRMapping<&'a VMR>, SvsmError> {
        let mapping = if let Some(f) = file {
            create_file_mapping(f, offset, size, flags)?
        } else {
            create_anon_mapping(size, flags)?
        };

        if flags.contains(VMFileMappingFlags::Fixed) {
            VMRMapping::new_at(vmr, addr, mapping)
        } else {
            VMRMapping::new_hint(vmr, addr, mapping)
        }
    }

    pub fn mmap_kernel(
        &self,
        addr: VirtAddr,
        file: Option<&FileHandle>,
        offset: usize,
        size: usize,
        flags: VMFileMappingFlags,
    ) -> Result<VirtAddr, SvsmError> {
        let guard = Self::mmap_common(self.mm.kernel_range(), addr, file, offset, size, flags)?;
        Ok(guard.leak())
    }

    pub fn mmap_kernel_guard<'a>(
        &'a self,
        addr: VirtAddr,
        file: Option<&FileHandle>,
        offset: usize,
        size: usize,
        flags: VMFileMappingFlags,
    ) -> Result<VMRMapping<&'a VMR>, SvsmError> {
        Self::mmap_common(self.mm.kernel_range(), addr, file, offset, size, flags)
    }

    pub fn mmap_user(
        &self,
        addr: VirtAddr,
        file: Option<&FileHandle>,
        offset: usize,
        size: usize,
        flags: VMFileMappingFlags,
    ) -> Result<VirtAddr, SvsmError> {
        let vmr = self.mm.user_range().ok_or(SvsmError::Mem)?;
        let guard = Self::mmap_common(vmr, addr, file, offset, size, flags)?;
        Ok(guard.leak())
    }

    pub fn munmap_kernel(&self, addr: VirtAddr) -> Result<(), SvsmError> {
        self.mm.kernel_range().remove(addr)?;
        Ok(())
    }

    pub fn munmap_user(&self, addr: VirtAddr) -> Result<(), SvsmError> {
        let vmr = self.mm.user_range().ok_or(SvsmError::Mem)?;
        vmr.remove(addr).map(|_| ())
    }

    /// Removes all mappings from the user address space of this task.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, `Err(SvsmError)` on failure.
    pub fn munmap_user_all(&self) -> Result<(), SvsmError> {
        let vmr = self.mm.user_range().ok_or(SvsmError::Mem)?;
        vmr.remove_all();
        Ok(())
    }

    /// Resets the FPU/SSE state of the running task to the initial state, as
    /// a new task starts with. Must be called on the current task.
    pub fn reset_fpu_state(&self) {
        // Interrupts stay off so that a task switch cannot save the live
        // registers into the area between clearing and restoring it.
        let _irq = IrqGuard::new();
        let addr = u64::from(self.xsa.vaddr());
        // SAFETY: the XSAVE area is owned by this task and is only accessed
        // by the context switch code of the current CPU, which cannot run
        // with interrupts disabled, so nothing else accesses it while the
        // slice exists. The area is sized for the enabled features, and
        // init_xsave_area() fills it with a valid initial state.
        unsafe {
            init_xsave_area(core::slice::from_raw_parts_mut(
                addr as *mut u8,
                self.xsa.len(),
            ));
            sse_restore_context(addr);
        }
    }

    /// Adds an object to the current task.
    ///
    /// # Arguments
    ///
    /// * `obj` - The object to be added.
    ///
    /// # Returns
    ///
    /// * `Result<ObjHandle, SvsmError>` - Returns the object handle for the object
    ///   to be added if successful, or an `SvsmError` on failure.
    ///
    /// # Errors
    ///
    /// This function will return an error if allocating the object handle fails.
    pub fn add_obj(&self, obj: Arc<dyn Obj>) -> Result<ObjHandle, SvsmError> {
        let table = self.obj_table()?;
        let mut objs = table.lock_write();
        let last_key = objs
            .keys()
            .last()
            .map_or(Some(0), |k| u32::from(*k).checked_add(1))
            .ok_or(SvsmError::from(ObjError::InvalidHandle))?;
        let id = ObjHandle::new(if last_key != objs.len() as u32 {
            objs.keys()
                .enumerate()
                .find(|&(i, key)| i as u32 != u32::from(*key))
                .unwrap()
                .0 as u32
        } else {
            last_key
        });

        objs.insert(id, obj);

        Ok(id)
    }

    /// Adds an object to the current task and maps it to a given object-id.
    ///
    /// # Arguments
    ///
    /// * `obj` - The object to be added.
    /// * `handle` - Object handle to reference the object.
    ///
    /// # Returns
    ///
    /// * `Result<ObjHandle, SvsmError>` - Returns the object handle for the object
    ///   to be added if successful, or an `SvsmError` on failure.
    ///
    /// # Errors
    ///
    /// This function will return an error if allocating the object handle
    /// fails or the object id is already in use.
    pub fn add_obj_at(&self, obj: Arc<dyn Obj>, handle: ObjHandle) -> Result<ObjHandle, SvsmError> {
        let table = self.obj_table()?;
        let mut objs = table.lock_write();

        if objs.get(&handle).is_some() {
            return Err(SvsmError::from(ObjError::Busy));
        }

        objs.insert(handle, obj);

        Ok(handle)
    }

    /// Removes an object from the current task.
    ///
    /// # Arguments
    ///
    /// * `id` - The ObjHandle for the object to be removed.
    ///
    /// # Returns
    ///
    /// * `Result<Arc<dyn Obj>>, SvsmError>` - Returns the removed `Arc<dyn Obj>`
    ///   on success, or an `SvsmError` on failure.
    ///
    /// # Errors
    ///
    /// This function will return an error if the object handle id does not
    /// exist in the current task.
    pub fn remove_obj(&self, id: ObjHandle) -> Result<Arc<dyn Obj>, SvsmError> {
        self.obj_table()?
            .lock_write()
            .remove(&id)
            .ok_or(ObjError::NotFound.into())
    }

    /// Retrieves an object from the current task.
    ///
    /// # Arguments
    ///
    /// * `id` - The ObjHandle for the object to be retrieved.
    ///
    /// # Returns
    ///
    /// * `Result<Arc<dyn Obj>>, SvsmError>` - Returns the `Arc<dyn Obj>` on
    ///   success, or an `SvsmError` on failure.
    ///
    /// # Errors
    ///
    /// This function will return an error if the object handle id does not exist
    /// in the current task.
    pub fn get_obj(&self, id: ObjHandle) -> Result<Arc<dyn Obj>, SvsmError> {
        self.obj_table()?
            .lock_read()
            .get(&id)
            .cloned()
            .ok_or(ObjError::NotFound.into())
    }

    /// Returns the log of the task, which the kernel writes its messages to.
    pub fn log(&self) -> Arc<dyn Obj> {
        self.log.clone()
    }

    fn attach_stdout(&self) {
        // Like on Linux, descriptor 0 is standard input, which is empty, and
        // the log is standard output and standard error. Attaching an object
        // to 0 also keeps it from being handed out for another object.
        self.add_obj_at(stdin_open(), ObjHandle::new(STDIN_FILENO))
            .expect("Failed to attach stdin");
        for fd in [STDOUT_FILENO, STDERR_FILENO] {
            self.add_obj_at(self.log.clone(), ObjHandle::new(fd))
                .expect("Failed to attach log");
        }
    }
}

pub fn is_task_fault(vaddr: VirtAddr) -> bool {
    (vaddr >= USER_MEM_START && vaddr < USER_MEM_END)
        || (vaddr >= SVSM_PERTASK_BASE && vaddr < SVSM_PERTASK_END)
}

/// Finished the setup of a new thread by doing all setup work which needs to
/// happen in the context of the new thread.
///
/// Right now this is mostly work done also in the switch_to() function after
/// the task switch happened, as new threads do not go through this path when they
/// first run.
#[unsafe(no_mangle)]
unsafe fn complete_new_thread(prev: usize, xsa_addr: u64) {
    // Re-enable IRQs here, as they are still disabled from the
    // schedule()/sched_init() functions. After the context switch the IrqGuard
    // from the previous task is not dropped, which causes IRQs to stay
    // disabled in the new task.
    // This only needs to be done for the first time a task runs. Any
    // subsequent task switches will go through schedule() and there the guard
    // is dropped, re-enabling IRQs.
    irqs_enable();

    // SAFETY: the scheduler passes the correct pointer to the previous task.
    let prev_task = unsafe { complete_task_switch(prev) };

    // Drop the previous task reference now that interrupts are reenabled.
    // This ensures that the task destructor will run with interrupts enabled.
    drop(prev_task);

    // SAFETY: The caller takes responsibility for the correctness of the save
    // area address.
    unsafe {
        sse_restore_context(xsa_addr);
    }
}

/// Runs the first time a new task is scheduled, in the context of the new
/// task. Any first-time initialization specific to user-tasks need to happen
/// here.
///
/// # Arguments:
///
/// * `info_ptr` - Pointer to a UserExecInfo structure.
/// * `_unused` - Unused parameter, is the start parameter for kernel tasks
/// * `ctxt` - Mutable reference to a struct X86ExceptionContext which must be
///   prepared for the return-to-user path.
///
/// # Safety
///
/// This is called from assembly code. The caller needs to ensure the
/// parameters are passed correctly.
#[unsafe(no_mangle)]
unsafe fn run_user_task(info_ptr: *mut UserExecInfo, _unused: u64, ctxt: &mut X86ExceptionContext) {
    // SAFETY: The raw pointer was extracted from a Box in
    // allocate_utask_stack() to move ownership to a new process.
    let info = unsafe { Box::from_raw(info_ptr) };

    let (entry, sp) = match exec(*info) {
        Ok(e) => e,
        Err(e) => {
            log::error!("Failed to load ELF binary: {e:?}");
            terminate(Some(TaskExitStatus::Exited(127)));
        }
    };

    init_user_context(ctxt, entry, sp);
}

/// Prepares an exception context for entering a newly loaded user-mode
/// program, with cleared general purpose registers.
///
/// # Arguments
///
/// * `ctxt` - The context used for the return to user mode.
/// * `entry` - The entry point of the program.
/// * `sp` - The initial stack pointer of the program.
pub(super) fn init_user_context(ctxt: &mut X86ExceptionContext, entry: u64, sp: VirtAddr) {
    ctxt.regs = X86GeneralRegs::default();
    ctxt.frame = X86InterruptFrame {
        rip: entry as usize,
        cs: (SVSM_USER_CS | SVSM_USER_CPL).into(),
        flags: EFLAGS_INIT | EFLAGS_IF,
        rsp: sp.into(),
        ss: (SVSM_USER_DS | SVSM_USER_CPL).into(),
    };

    // Like on Linux, the stack pointer points to argc and is 16-byte aligned.
    debug_assert!(is_aligned(ctxt.frame.rsp, 16));
}

/// # Safety
/// This function must only be invoked as a thread start function, and must
/// be invoked according to the start parameter data type expected by the entry
/// point.
unsafe fn run_kernel_task<T: KernelThreadStartParameter>(entry: fn(T), start_parameter: usize) {
    // SAFETY: the `usize` start parameter was generated from an earlier call
    // to `KernelThreadStartParameter::to_usize` when the start argument was
    // prepared for use in the initial stack context, and therefore the safety
    // requirements of `from_usize` are met.  The exception is if this task
    // starts via an unsafe start function, in which case safety is the
    // responsibility of whoever created the thread, and is not required to be
    // assured here.
    entry(unsafe { T::from_usize(start_parameter) });
}

fn task_exit() {
    terminate(None);
}

#[cfg(all(test, test_in_svsm))]
mod tests {
    use super::{Arc, TaskPointer};
    use crate::cpu::percpu::current_task;
    use crate::error::SvsmError;
    use crate::fs::{FsError, FsObj, create, open_read, opendir, unlink};
    use crate::locking::SpinLock;
    use crate::syscall::ObjHandle;
    use crate::task::{
        KernelThreadStartInfo, TaskExitStatus, exec_user, schedule, start_kernel_task,
        start_kernel_thread, wait_for_termination,
    };
    use core::arch::asm;
    use core::arch::global_asm;
    use core::sync::atomic::{AtomicBool, Ordering};

    fn rename_task(_: usize) {
        let task = current_task();
        task.set_task_name(Arc::from("renamed"));
        assert_eq!(&*task.get_task_name(), "renamed");
        log::info!("The log prefix is the new name");
    }

    fn open_and_exit(_: usize) {
        let file = create("/close_objs_test").unwrap();
        current_task()
            .add_obj(Arc::new(FsObj::new_file(file)))
            .unwrap();
        // The task exits without closing the file.
    }

    /// Checks that a terminated task that is kept no longer holds its file.
    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_close_objs_on_terminate() {
        let task = start_kernel_task(KernelThreadStartInfo::new(open_and_exit, 0), "close objs")
            .expect("Failed to start the task");
        wait_for_termination(task.clone());
        let file = open_read("/close_objs_test").unwrap();
        drop(
            file.deny_write()
                .expect("The file is still open for writing"),
        );
        drop(file);
        unlink("/close_objs_test").unwrap();
        drop(task);
    }

    /// The thread started by `share_objs_parent()`.
    static SHARED_THREAD: SpinLock<Option<TaskPointer>> = SpinLock::new(None);
    /// Set once the parent has terminated, for the thread to go on.
    static SHARED_PARENT_GONE: AtomicBool = AtomicBool::new(false);
    /// Set by the thread if it could still use the object of the parent.
    static SHARED_OBJ_OPEN: AtomicBool = AtomicBool::new(false);

    /// Opens a file for writing, starts a thread and exits.
    fn share_objs_parent(_: usize) {
        let file = create("/close_objs_shared").unwrap();
        let handle = current_task()
            .add_obj(Arc::new(FsObj::new_file(file)))
            .unwrap();
        let thread = start_kernel_thread(KernelThreadStartInfo::new(
            share_objs_thread,
            u32::from(handle) as usize,
        ))
        .expect("Failed to start the thread");
        *SHARED_THREAD.lock() = Some(thread);
    }

    /// Checks that the file is still open after the parent terminated.
    fn share_objs_thread(handle: usize) {
        while !SHARED_PARENT_GONE.load(Ordering::Acquire) {
            schedule();
        }
        let obj = current_task().get_obj(ObjHandle::new(handle as u32));
        SHARED_OBJ_OPEN.store(obj.is_ok(), Ordering::Release);
    }

    /// Checks that shared objects stay open while one task runs, and are
    /// closed once both terminated, even if both are kept.
    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_close_shared_objs() {
        let is_text_busy = |err| matches!(err, SvsmError::FileSystem(FsError::TextBusy));

        let parent = start_kernel_task(
            KernelThreadStartInfo::new(share_objs_parent, 0),
            "share objs",
        )
        .expect("Failed to start the task");
        wait_for_termination(parent.clone());

        // The thread still has the file open for writing.
        let file = open_read("/close_objs_shared").unwrap();
        assert!(is_text_busy(file.deny_write().unwrap_err()));

        SHARED_PARENT_GONE.store(true, Ordering::Release);
        let thread = SHARED_THREAD.lock().take().expect("No thread was started");
        wait_for_termination(thread.clone());
        assert!(SHARED_OBJ_OPEN.load(Ordering::Acquire));

        // Both tasks are kept, but the file is no longer open for writing.
        drop(
            file.deny_write()
                .expect("The file is still open for writing"),
        );
        drop(file);
        unlink("/close_objs_shared").unwrap();
        drop(thread);
        drop(parent);
    }

    /// Checks that a task can be renamed.
    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_set_task_name() {
        let task = start_kernel_task(KernelThreadStartInfo::new(rename_task, 0), "rename task")
            .expect("Failed to start the rename task");
        wait_for_termination(task.clone());
        assert_eq!(&*task.get_task_name(), "renamed");
    }

    /// Checks that a user task whose binary cannot be loaded does not end
    /// with the status of success.
    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_exec_failure_exit_status() {
        let task = exec_user("/does-not-exist", opendir("/").unwrap()).unwrap();
        wait_for_termination(task.clone());
        assert_eq!(task.get_exit_status().unwrap(), TaskExitStatus::Exited(127));
    }

    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_media_and_x87_instructions() {
        let ret: u64;
        unsafe {
            asm!("call test_fpu", out("rax") ret, options(att_syntax));
        }

        assert_eq!(ret, 0);
    }

    global_asm!(
        r#"
    .section .text
    test_fpu:
        movq $0x3ff, %rax
        shl $52, %rax
        // rax contains 1.0 in Double Precision FP representation
        movq %rax, %xmm1
        movapd %xmm1, %xmm3

        movq $0x400, %rax
        shl $52, %rax
        // rax contains 2.0 in Double Precision FP representation
        movq %rax, %xmm2

        divsd %xmm2, %xmm3
        movq $0, %rax
        ret
        "#,
        options(att_syntax)
    );

    global_asm!(
        r#"
    .section .text
    check_fpu:
        movq $1, %rax
        movq $0x3ff, %rbx
        shl $52, %rbx
        // rbx contains 1.0 in Double Precision FP representation
        movq %rbx, %xmm4
        movapd %xmm4, %xmm6
        comisd %xmm4, %xmm1
        jnz 1f

        movq $0x400, %rbx
        shl $52, %rbx
        // rbx contains 2.0 in Double Precision FP representation
        movq %rbx, %xmm5
        comisd %xmm5, %xmm2
        jnz 1f

        divsd %xmm5, %xmm6
        comisd %xmm6, %xmm3
        jnz 1f
        movq $0, %rax
    1:
        ret
        "#,
        options(att_syntax)
    );

    global_asm!(
        r#"
    .section .text
    alter_fpu:
        movq $0x400, %rax
        shl $52, %rax
        // rax contains 2.0 in Double Precision FP representation
        movq %rax, %xmm1
        movapd %xmm1, %xmm3

        movq $0x3ff, %rax
        shl $52, %rax
        // rax contains 1.0 in Double Precision FP representation
        movq %rax, %xmm2
        divsd %xmm3, %xmm2
        movq $0, %rax
        ret
        "#,
        options(att_syntax)
    );

    #[test]
    #[cfg_attr(not(test_in_svsm), ignore = "Can only be run inside guest")]
    fn test_fpu_context_switch() {
        let task1 = start_kernel_task(KernelThreadStartInfo::new(task1, 1), "task1")
            .expect("Failed to launch request processing task");

        wait_for_termination(task1);
    }

    fn task1(start_parameter: usize) {
        assert_eq!(start_parameter, 1);

        let ret: u64;
        unsafe {
            asm!("call test_fpu", options(att_syntax));
        }

        let task2 = start_kernel_task(KernelThreadStartInfo::new(task2, 2), "task2")
            .expect("Failed to launch request processing task");

        wait_for_termination(task2);

        unsafe {
            asm!("call check_fpu", out("rax") ret, options(att_syntax));
        }
        assert_eq!(ret, 0);
    }

    fn task2(start_parameter: usize) {
        assert_eq!(start_parameter, 2);
        unsafe {
            asm!("call alter_fpu", options(att_syntax));
        }
    }
}
