// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (C) Coconut-SVSM authors

//! Owned CPU startup state and local initialization.

extern crate alloc;

use super::ShadowStackInit;
use super::control_regs::{read_cr0, read_cr4};
use super::efer::{disable_syscall_insn, read_efer};
use super::features::{Feature, cpu_has_feat};
use super::isst::{
    double_fault_shadow_stack, init_double_fault_shadow_stack, init_isst, load_isst,
};
use super::percpu::PerCpuShared;
#[cfg(target_os = "none")]
use super::percpu::allocate_percpu_section;
use super::percpu::{
    initialize_percpu_area, mark_percpu_ready, percpu_gs_base, try_current_cpu_index,
};
use super::shadow_stack::{init_initial_shadow_stack, init_shadow_stack, is_cet_ss_enabled};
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
use crate::mm::pagetable::{
    PTEntryFlags, PageTable, PageTablePart, init_percpu_pgtable, load_initial_pgtable,
};
use crate::mm::vm::{Mapping, VMKernelStack};
use crate::mm::{
    PAGE_SIZE, PageBox, STACK_SIZE, SVSM_CONTEXT_SWITCH_SHADOW_STACK, SVSM_CONTEXT_SWITCH_STACK,
    SVSM_PERCPU_BASE, SVSM_SHADOW_STACK_ISST_DF_BASE, SVSM_SHADOW_STACKS_INIT_TASK,
    SVSM_STACK_IST_DF_BASE,
};
use crate::platform::SvsmPlatform;
use crate::sev::utils::RMPFlags;
use crate::sev::vmsa::{VMSAControl, VmsaPage};
use crate::task::{init_context_switch_stack, init_current_stack, set_current_stack};
use crate::types::{SVSM_TR_ATTRIBUTES, SVSM_TSS};
use crate::utils::MemoryRegion;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{forget, size_of};

#[derive(Debug)]
struct CpuStacks {
    context_switch: VirtAddr,
    init_shadow: Option<VirtAddr>,
    double_fault: VirtAddr,
    double_fault_shadow: Option<VirtAddr>,
}

/// Owns the initial CPU-local mappings until the target CPU starts.
#[derive(Debug)]
struct CpuMappings {
    subtree: PageTablePart,
    backing: Vec<Mapping>,
}

impl CpuMappings {
    fn prepare(cpu_index: usize) -> Result<(Self, CpuStacks), SvsmError> {
        let mut mappings = Self {
            subtree: PageTablePart::new(SVSM_PERCPU_BASE),
            backing: Vec::new(),
        };
        #[cfg(target_os = "none")]
        {
            let (base, section) = allocate_percpu_section(cpu_index)?;
            mappings.map(base, section)?;
        }
        #[cfg(not(target_os = "none"))]
        let _ = cpu_index;

        let context_switch = mappings.allocate_stack(SVSM_CONTEXT_SWITCH_STACK)?;
        let double_fault = mappings.allocate_stack(SVSM_STACK_IST_DF_BASE)?;

        let (init_shadow, double_fault_shadow) = if cpu_has_feat(Feature::CetSS) {
            let init = mappings
                .allocate_shadow_stack(SVSM_SHADOW_STACKS_INIT_TASK, ShadowStackInit::Init)?;
            mappings.allocate_shadow_stack(
                SVSM_CONTEXT_SWITCH_SHADOW_STACK,
                ShadowStackInit::ContextSwitch,
            )?;
            let df = mappings.allocate_shadow_stack(
                SVSM_SHADOW_STACK_ISST_DF_BASE,
                ShadowStackInit::Exception,
            )?;
            (Some(init), Some(df))
        } else {
            (None, None)
        };

        Ok((
            mappings,
            CpuStacks {
                context_switch,
                init_shadow,
                double_fault,
                double_fault_shadow,
            },
        ))
    }

    fn map(&mut self, base: VirtAddr, mapping: Mapping) -> Result<(), SvsmError> {
        for offset in (0..mapping.mapping_size()).step_by(PAGE_SIZE) {
            if let Some(paddr) = mapping.map(offset) {
                let flags = PTEntryFlags::PRESENT | PTEntryFlags::GLOBAL | mapping.pt_flags(offset);
                self.subtree.map_4k(base + offset, paddr, flags, false)?;
            }
        }
        self.backing.push(mapping);
        Ok(())
    }

    fn allocate_stack(&mut self, base: VirtAddr) -> Result<VirtAddr, SvsmError> {
        let stack = VMKernelStack::new()?;
        let top = (base + stack.top_of_stack()).align_down(16);
        self.map(base, Arc::new(stack))?;
        Ok(top)
    }

    fn allocate_shadow_stack(
        &mut self,
        base: VirtAddr,
        init: ShadowStackInit,
    ) -> Result<VirtAddr, SvsmError> {
        let stack = VMKernelStack::new_shadow()?;
        let top = base + stack.top_of_stack();
        let page = stack.shadow_page();
        self.map(base, Arc::new(stack))?;
        let (_, ssp) = init_shadow_stack(&page, top, init);
        Ok(ssp)
    }
}

/// Owned resources handed from CPU preparation to the target CPU.
#[derive(Debug)]
pub struct CpuLaunch {
    shared: &'static PerCpuShared,
    pgtable: PageBox<PageTable>,
    mappings: CpuMappings,
    stacks: CpuStacks,
    svsm_vmsa: Option<VmsaPage>,
    current_stack: MemoryRegion<VirtAddr>,
}

impl CpuLaunch {
    fn new(
        shared: &'static PerCpuShared,
        mut pgtable: PageBox<PageTable>,
        mappings: CpuMappings,
        stacks: CpuStacks,
        current_stack: MemoryRegion<VirtAddr>,
    ) -> Self {
        pgtable.populate_pgtbl_part(&mappings.subtree);
        Self {
            shared,
            pgtable,
            mappings,
            stacks,
            svsm_vmsa: None,
            current_stack,
        }
    }

    pub fn new_bsp(
        shared: &'static PerCpuShared,
        pgtable: PageBox<PageTable>,
        current_stack: MemoryRegion<VirtAddr>,
    ) -> Self {
        // The BSP already runs on this root. Keep it alive if preparation
        // fails so the panic handler can still use the boot mappings.
        let (mappings, stacks) =
            CpuMappings::prepare(shared.cpu_index()).expect("Failed to prepare BSP mappings");
        Self::new(shared, pgtable, mappings, stacks, current_stack)
    }

    pub(super) fn new_application(
        shared: &'static PerCpuShared,
        pgtable: PageBox<PageTable>,
    ) -> Result<Self, SvsmError> {
        let (mappings, stacks) = CpuMappings::prepare(shared.cpu_index())?;
        let stack_bottom = stacks.context_switch.checked_sub(STACK_SIZE).unwrap();
        let current_stack = MemoryRegion::new(stack_bottom, STACK_SIZE);
        Ok(Self::new(shared, pgtable, mappings, stacks, current_stack))
    }

    pub fn shared(&self) -> &'static PerCpuShared {
        self.shared
    }

    pub fn pgtable(&self) -> &PageTable {
        &self.pgtable
    }

    pub fn context_switch_stack(&self) -> VirtAddr {
        self.stacks.context_switch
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
                .context_switch_stack()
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
///
/// # Safety
/// The caller must be running on the target CPU with the launch root active.
pub unsafe fn initialize_cpu(
    launch: CpuLaunch,
    platform: &dyn SvsmPlatform,
) -> Result<(), SvsmError> {
    let cpu_index = launch.shared.cpu_index();
    let pgtable = PageBox::leak(launch.pgtable);
    // The target CPU now owns the mappings. Its initial root and all of its
    // task roots borrow the subtree and backing pages for the CPU's lifetime.
    forget(launch.mappings);
    // SAFETY: The launch record is consumed once on its target CPU, whose
    // active root already maps its private section for the CPU's lifetime.
    unsafe { initialize_percpu_area(cpu_index) };
    init_percpu_shared(launch.shared);
    init_percpu_pgtable(pgtable);
    init_context_switch_stack(launch.stacks.context_switch);
    init_current_stack();
    init_initial_shadow_stack(launch.stacks.init_shadow);
    init_double_fault_stack(Some(launch.stacks.double_fault));
    init_double_fault_shadow_stack(launch.stacks.double_fault_shadow);
    setup_tss(double_fault_stack().unwrap());
    init_isst(double_fault_shadow_stack());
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

#[cfg(all(test, test_in_svsm))]
#[test]
fn fixed_cpu_stacks_have_guard_pages() {
    use crate::mm::STACK_TOTAL_SIZE;
    use crate::mm::pagetable::with_pgtable;

    let guard_size = (STACK_TOTAL_SIZE - STACK_SIZE) / 2;
    with_pgtable(|pgtable| {
        assert!(pgtable.phys_addr(SVSM_PERCPU_BASE).is_err());
        for base in [SVSM_CONTEXT_SWITCH_STACK, SVSM_STACK_IST_DF_BASE] {
            for offset in (0..STACK_TOTAL_SIZE).step_by(PAGE_SIZE) {
                let mapped = pgtable.phys_addr(base + offset).is_ok();
                assert_eq!(
                    mapped,
                    (guard_size..guard_size + STACK_SIZE).contains(&offset)
                );
            }
        }
    });
}
