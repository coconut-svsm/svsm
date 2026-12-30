// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Roy Hopkins <rhopkins@suse.de>

mod exec;
mod initstack;
mod pcid;
mod schedule;
mod task_mm;
mod tasks;
mod waiting;

pub use schedule::{
    RunQueue, TASKLIST, context_switch_stack, create_user_task, current_stack, finish_user_task,
    go_idle, is_current_task, schedule, schedule_init, scheduler_idle, set_affinity,
    set_current_stack, setup_idle_task, start_kernel_task, start_kernel_thread, terminate,
    wait_for_termination, wake_and_schedule_task,
};
pub(crate) use schedule::{init_context_switch_stack, init_current_stack};

pub use tasks::{
    INITIAL_TASK_ID, KernelThreadStartInfo, TASK_FLAG_SHARE_PT, Task, TaskContext, TaskError,
    TaskExitStatus, TaskListAdapter, TaskPointer, TaskRunListAdapter, TaskState, is_task_fault,
};

pub use exec::{ARG_MAX, ExecFile, UserExecInfo, exec_current, exec_user, open_exec};
pub use initstack::InitialStack;
pub use waiting::WaitQueue;
