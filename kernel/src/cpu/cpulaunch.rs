// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (C) Coconut-SVSM authors

//! Owned CPU startup state and local initialization.

use super::control_regs::{read_cr0, read_cr4};
use super::efer::{disable_syscall_insn, read_efer};
use super::features::{Feature, cpu_has_feat};
use super::isst::{
    double_fault_shadow_stack, init_double_fault_shadow_stack, init_isst, load_isst,
};
use super::percpu::PerCpu;
use super::percpu::PerCpuShared;
use super::percpu::{mark_percpu_ready, percpu_gs_base, try_current_cpu_index};
use super::shadow_stack::{init_initial_shadow_stack, is_cet_ss_enabled};
use super::smp::init_percpu_shared;
use super::tss::{
    TSS_LIMIT, double_fault_stack, init_double_fault_stack, load_gdt_tss, setup_tss, tss_address,
};
use super::vmsa::{init_percpu_svsm_vmsa, init_svsm_vmsa};
use super::vmsa::{svsm_code_segment, svsm_data_segment, svsm_gdt_segment, svsm_idt_segment};
use super::x86::apic_id;
use crate::address::PhysAddr;
use crate::address::{Address, VirtAddr};
use crate::error::SvsmError;
use crate::hyperv::{self, allocate_hypercall_pages};
use crate::mm::PageBox;
use crate::mm::pagetable::{PageTable, init_percpu_pgtable, load_initial_pgtable};
use crate::platform::SvsmPlatform;
use crate::sev::utils::RMPFlags;
use crate::sev::vmsa::{VMSAControl, VmsaPage};
use crate::task::{init_context_switch_stack, init_current_stack, set_current_stack};
use crate::types::{SVSM_TR_ATTRIBUTES, SVSM_TSS};
use crate::utils::MemoryRegion;
use core::mem::size_of;

#[derive(Debug)]
pub struct ExceptionStacks {
    pub(super) double_fault: VirtAddr,
    pub(super) double_fault_shadow: Option<VirtAddr>,
}

/// Owned resources handed from CPU preparation to the target CPU.
#[derive(Debug)]
pub struct CpuLaunch {
    percpu: &'static PerCpu,
    shared: &'static PerCpuShared,
    pgtable: PageBox<PageTable>,
    context_switch_stack: VirtAddr,
    init_shadow_stack: Option<VirtAddr>,
    exception_stacks: ExceptionStacks,
    svsm_vmsa: Option<VmsaPage>,
    current_stack: MemoryRegion<VirtAddr>,
}

impl CpuLaunch {
    pub fn new(
        percpu: &'static PerCpu,
        shared: &'static PerCpuShared,
        pgtable: PageBox<PageTable>,
        context_switch_stack: VirtAddr,
        init_shadow_stack: Option<VirtAddr>,
        exception_stacks: ExceptionStacks,
        current_stack: MemoryRegion<VirtAddr>,
    ) -> Self {
        Self {
            percpu,
            shared,
            pgtable,
            context_switch_stack,
            init_shadow_stack,
            exception_stacks,
            svsm_vmsa: None,
            current_stack,
        }
    }

    pub fn new_application(
        percpu: &'static PerCpu,
        shared: &'static PerCpuShared,
        pgtable: PageBox<PageTable>,
        context_switch_stack: VirtAddr,
        init_shadow_stack: Option<VirtAddr>,
        exception_stacks: ExceptionStacks,
    ) -> Self {
        let current_stack = MemoryRegion::new(
            context_switch_stack
                .checked_sub(crate::mm::STACK_SIZE)
                .unwrap(),
            crate::mm::STACK_SIZE,
        );
        Self::new(
            percpu,
            shared,
            pgtable,
            context_switch_stack,
            init_shadow_stack,
            exception_stacks,
            current_stack,
        )
    }

    pub fn shared(&self) -> &'static PerCpuShared {
        self.shared
    }

    pub fn pgtable(&self) -> &PageTable {
        &self.pgtable
    }

    pub fn context_switch_stack(&self) -> VirtAddr {
        self.context_switch_stack
    }

    pub fn get_initial_context(&self, start_rip: u64) -> hyperv::HvInitialVpContext {
        let cpu_index = self.shared.cpu_index();
        let data_segment = svsm_data_segment();
        let mut gs_segment = data_segment;
        gs_segment.base = percpu_gs_base(cpu_index) as u64;

        hyperv::HvInitialVpContext {
            rip: start_rip,
            // The context-switch stack is also mapped into the first task's
            // root, so it can be used until the switch to that task completes.
            rsp: self
                .context_switch_stack
                .checked_sub(size_of::<*mut Self>())
                .unwrap()
                .into(),
            rflags: 2,

            cs: svsm_code_segment(),
            ss: data_segment,
            ds: data_segment,
            es: data_segment,
            fs: data_segment,
            gs: gs_segment,
            tr: hyperv::HvSegmentRegister {
                selector: SVSM_TSS,
                attributes: SVSM_TR_ATTRIBUTES,
                limit: TSS_LIMIT as u32,
                base: tss_address(cpu_index),
            },

            gdtr: svsm_gdt_segment(),
            idtr: svsm_idt_segment(),

            cr0: read_cr0().bits(),
            cr3: self.pgtable.cr3_value().into(),
            cr4: read_cr4().bits(),
            efer: read_efer().bits(),
            pat: 0x0007040600070406u64,

            ..Default::default()
        }
    }

    pub fn alloc_svsm_vmsa(
        &mut self,
        vtom: u64,
        context: &hyperv::HvInitialVpContext,
    ) -> Result<(), SvsmError> {
        let mut vmsa = VmsaPage::new(RMPFlags::VMPL1)?;
        init_svsm_vmsa(&mut vmsa, vtom, context);
        vmsa.enable();
        self.svsm_vmsa = Some(vmsa);
        Ok(())
    }

    pub fn svsm_vmsa_info(&self) -> Option<(PhysAddr, u64)> {
        self.svsm_vmsa
            .as_ref()
            .map(|vmsa| (vmsa.paddr(), vmsa.sev_features))
    }
}

/// Initialize state which must be installed by the CPU that owns it.
pub fn initialize_cpu(launch: CpuLaunch, platform: &dyn SvsmPlatform) -> Result<(), SvsmError> {
    let cpu_index = launch.shared.cpu_index();
    let pgtable = PageBox::leak(launch.pgtable);
    if launch.percpu.initialize_percpu_area(cpu_index) {
        init_percpu_shared(launch.shared);
        init_percpu_pgtable(pgtable);
        init_context_switch_stack(launch.context_switch_stack);
        init_current_stack();
        init_initial_shadow_stack(launch.init_shadow_stack);
        init_double_fault_stack(Some(launch.exception_stacks.double_fault));
        init_double_fault_shadow_stack(launch.exception_stacks.double_fault_shadow);
        setup_tss(double_fault_stack().unwrap());
        init_isst(double_fault_shadow_stack());
    }
    if let Some(vmsa) = launch.svsm_vmsa {
        init_percpu_svsm_vmsa(vmsa);
    }

    // SAFETY: the per-CPU virtual range, stack, TSS, and ISST have been
    // populated in this page table before the CPU is allowed to use it.
    unsafe { load_initial_pgtable() };

    load_gdt_tss(true);

    if is_cet_ss_enabled() {
        load_isst();
    }

    set_current_stack(launch.current_stack);
    debug_assert!(try_current_cpu_index().is_none());
    mark_percpu_ready(cpu_index);

    // User-mode system calls rely on the syscall instruction raising #UD.
    disable_syscall_insn();
    platform.setup_percpu_current()?;

    // The BSP allocates these later, when Hyper-V is initialized.
    if cpu_index != 0 && cpu_has_feat(Feature::HyperV) {
        allocate_hypercall_pages()?;
    }
    assert_eq!(apic_id(), launch.shared.apic_id());
    Ok(())
}
