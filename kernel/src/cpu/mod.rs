// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

#[macro_use]
pub mod percpu;

pub mod apic;
pub mod control_regs;
pub mod cpuid;
pub mod cpulaunch;
pub mod cpuset;
pub mod efer;
pub mod extable;
pub mod features;
pub mod fsbase;
pub mod gdt;
pub mod idt;
pub mod ipi;
pub mod irq_state;
pub mod isst;
pub mod mem;
pub mod msr;
pub mod registers;
pub mod shadow_stack;
pub mod smp;
pub mod sse;
pub mod tlb;
pub mod tss;
pub mod vc;
pub mod vmsa;
pub mod x86;

pub use apic::LocalApic;
pub use idt::common::X86ExceptionContext;
pub use irq_state::{
    IrqGuard, IrqState, TprGuard, irq_nesting_count, irqs_disable, irqs_disabled, irqs_enable,
    irqs_enabled, lower_tpr, raise_tpr,
};
pub use registers::{X86GeneralRegs, X86InterruptFrame, X86SegmentRegs};
pub use shadow_stack::ShadowStackInit;
pub use tlb::*;
