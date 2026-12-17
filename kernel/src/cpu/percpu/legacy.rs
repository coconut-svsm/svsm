// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;

use super::super::ipi::IpiState;
use super::super::smp::this_cpu_shared;
use super::key::{percpu_caa_base, percpu_vmsa_base};
use crate::address::{Address, PhysAddr, VirtAddr};
use crate::cpu::IrqGuard;
use crate::cpu::apic::init_apic_emulation;
use crate::cpu::cpuset::MAX_CPUS;
use crate::cpu::tlb::flush_tlb_global_percpu_page;
use crate::cpu::vmsa::{init_guest_vmsa, reset_ip};
use crate::error::SvsmError;
use crate::locking::{
    LockGuard, RWLock, RWLockIrqSafe, ReadLockGuardIrqSafe, SpinLock, WriteLockGuardIrqSafe,
};
use crate::mm::pagetable::{PTEntryFlags, PageTable, with_pgtable_mut};
use crate::requests::SvsmCaa;
use crate::sev::utils::RMPFlags;
use crate::sev::vmsa::VmsaPage;
use crate::task::RunQueue;
use crate::task::TaskPointer;
use crate::task::schedule;
use crate::task::scheduler_idle;
use crate::task::wake_and_schedule_task;
use crate::types::{PAGE_SIZE, PageSize};
use crate::utils::MemoryRegion;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::offset_of;
use core::ptr::NonNull;
use core::slice::Iter;
use core::sync::atomic::AtomicBool;
use core::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering;
use cpuarch::vmsa::VMSA;

// PERCPU areas virtual addresses into shared memory
pub static PERCPU_AREAS: PerCpuAreas = PerCpuAreas::new();

// We use an UnsafeCell to allow for a static with interior mutability.
// Normally, we would need to guarantee synchronization on the backing
// datatype, but this is not needed because writes to the structure only occur
// at initialization, from CPU 0, and reads of the Vec should only occur after
// all writes are done.
#[derive(Debug)]
pub struct PerCpuAreas {
    areas: UnsafeCell<Vec<&'static PerCpuShared>>,
}

// SAFETY: Any operation that can affect synchronization safety is declared as
// unsafe, and therefore callers guarantee that synchronization is always
// maintained. Also see comment above struct declaration.
unsafe impl Sync for PerCpuAreas {}

impl PerCpuAreas {
    const fn new() -> Self {
        Self {
            areas: UnsafeCell::new(Vec::new()),
        }
    }

    /// # Safety
    /// The areas vector obtained here is not multi-thread safe, so the caller
    /// must guarantee that is not used in a context that expects multi-thread
    /// safety.
    unsafe fn get_areas(&self) -> &Vec<&'static PerCpuShared> {
        // SAFETY: the caller guarantees that accessing the unsafe cell is
        // appropriate.
        unsafe { &*self.areas.get() }
    }

    /// # Safety
    /// This function can only be invoked before any other processors have
    /// started.  Otherwise, accesses to the areas vector will not be safe.
    pub unsafe fn create_new(&self, apic_id: u32) -> &'static PerCpuShared {
        // SAFETY: the caller guarantees that it is safe to obtain a mutable
        // reference to the areas vector.
        let areas = unsafe { &mut *self.areas.get() };

        // Allocate a new shared per-CPU area to describe the APIC ID being
        // created.  The CPU index will be the next in sequence ased on the
        // size of the vector.  The new shared per-CPU area is allocated on
        // the heap so it is globally visible.
        let cpu_index = areas.len();
        assert!(cpu_index < MAX_CPUS, "CPU index out of range");
        let percpu_shared = Box::leak(Box::new(PerCpuShared::new(apic_id, cpu_index)));

        // Leak the box so the allocation persists with a static lifetime,
        // and install the allocated per-CPU area into the areas vector.
        areas.push(percpu_shared);

        percpu_shared
    }

    pub fn len(&self) -> usize {
        // SAFETY: it is safe to obtain a shared reference to the areas
        // vector because callers attempting to mutate the vector guarantee
        // that they cannot race with iteration.
        let areas = unsafe { self.get_areas() };
        areas.len()
    }

    pub fn is_empty(&self) -> bool {
        // SAFETY: it is safe to obtain a shared reference to the areas
        // vector because callers attempting to mutate the vector guarantee
        // that they cannot race with iteration.
        let areas = unsafe { self.get_areas() };
        areas.is_empty()
    }

    pub fn iter(&self) -> Iter<'_, &'static PerCpuShared> {
        // SAFETY: it is safe to obtain a shared reference to the areas
        // vector because callers attempting to mutate the vector guarantee
        // that they cannot race with iteration.
        let areas = unsafe { self.get_areas() };
        areas.iter()
    }

    // Fails if no such area exists or its address is NULL
    pub fn get_by_apic_id(&self, apic_id: u32) -> Option<&'static PerCpuShared> {
        // For this to not produce UB the only invariant we must
        // uphold is that there are no mutations or mutable aliases
        // going on when casting via as_ref(). This only happens via
        // Self::push(), which is intentionally unsafe and private.
        self.iter()
            .find(|shared| shared.apic_id() == apic_id)
            .copied()
    }

    /// Callers are expected to specify a valid CPU index.
    pub fn get_by_cpu_index(&self, index: usize) -> &'static PerCpuShared {
        // SAFETY: it is safe to obtain a shared reference to the areas
        // vector because callers attempting to mutate the vector guarantee
        // that they cannot race with iteration.
        let areas = unsafe { self.get_areas() };
        areas[index]
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct GuestVmsaRef {
    vmsa: Option<PhysAddr>,
    caa: Option<PhysAddr>,
    generation: u64,
    gen_in_use: u64,
}

impl GuestVmsaRef {
    pub const fn new() -> Self {
        GuestVmsaRef {
            vmsa: None,
            caa: None,
            generation: 1,
            gen_in_use: 0,
        }
    }

    pub fn needs_update(&self) -> bool {
        self.generation != self.gen_in_use
    }

    pub fn update_vmsa(&mut self, paddr: Option<PhysAddr>) {
        self.vmsa = paddr;
        self.generation += 1;
    }

    pub fn update_caa(&mut self, paddr: Option<PhysAddr>) {
        self.caa = paddr;
        self.generation += 1;
    }

    pub fn update_vmsa_caa(&mut self, vmsa: Option<PhysAddr>, caa: Option<PhysAddr>) {
        self.vmsa = vmsa;
        self.caa = caa;
        self.generation += 1;
    }

    pub fn set_updated(&mut self) {
        self.gen_in_use = self.generation;
    }

    pub fn vmsa_phys(&self) -> Option<PhysAddr> {
        self.vmsa
    }

    pub fn caa_phys(&self) -> Option<PhysAddr> {
        self.caa
    }

    pub fn vmsa(&mut self) -> &mut VMSA {
        assert!(self.vmsa.is_some());
        let vaddr = percpu_vmsa_base(this_cpu_shared().cpu_index());
        // SAFETY: The installed VMSA mapping is in the current CPU's slot,
        // and the mutable borrow of the locked state ensures exclusive access.
        unsafe { &mut *vaddr.as_mut_ptr::<VMSA>() }
    }

    pub fn caa(&self) -> Option<NonNull<SvsmCaa>> {
        let caa_phys = self.caa_phys()?;
        let offset = caa_phys.page_offset();
        let vaddr = percpu_caa_base(this_cpu_shared().cpu_index()) + offset;
        NonNull::new(vaddr.as_mut_ptr())
    }
}

#[derive(Debug)]
pub struct PerCpuShared {
    apic_id: u32,
    cpu_index: usize,
    guest_vmsa: SpinLock<GuestVmsaRef>,
    online: AtomicBool,
    ipi_irr: [AtomicU32; 8],
    ipi_pending: AtomicBool,
    nmi_pending: AtomicBool,

    ipi_state: IpiState,

    /// Task list that has been assigned for scheduling on this CPU.  This is
    /// visible across CPUs so that tasks can be queued to remote CPUs for
    /// execution.
    runqueue: RWLockIrqSafe<RunQueue>,
}

impl PerCpuShared {
    fn new(apic_id: u32, cpu_index: usize) -> Self {
        PerCpuShared {
            apic_id,
            cpu_index,
            guest_vmsa: SpinLock::new(GuestVmsaRef::new()),
            online: AtomicBool::new(false),
            ipi_irr: core::array::from_fn(|_| AtomicU32::new(0)),
            ipi_pending: AtomicBool::new(false),
            nmi_pending: AtomicBool::new(false),
            ipi_state: Default::default(),
            runqueue: RWLockIrqSafe::new(RunQueue::new()),
        }
    }

    pub const fn apic_id(&self) -> u32 {
        self.apic_id
    }

    pub const fn cpu_index(&self) -> usize {
        self.cpu_index
    }

    pub fn update_guest_vmsa_caa(&self, vmsa: PhysAddr, caa: PhysAddr) {
        let mut locked = self.guest_vmsa.lock();
        locked.update_vmsa_caa(Some(vmsa), Some(caa));
    }

    pub fn update_guest_vmsa(&self, vmsa: PhysAddr) {
        let mut locked = self.guest_vmsa.lock();
        locked.update_vmsa(Some(vmsa));
    }

    pub fn update_guest_caa(&self, caa: PhysAddr) {
        let mut locked = self.guest_vmsa.lock();
        locked.update_caa(Some(caa));
    }

    pub fn clear_guest_vmsa_if_match(&self, paddr: PhysAddr) {
        let mut locked = self.guest_vmsa.lock();
        if locked.vmsa.is_none() {
            return;
        }

        let vmsa_phys = locked.vmsa_phys();
        if vmsa_phys.unwrap() == paddr {
            locked.update_vmsa(None);
        }
    }

    pub fn set_online(&self) {
        self.online.store(true, Ordering::Release);
    }

    pub fn is_online(&self) -> bool {
        self.online.load(Ordering::Acquire)
    }

    pub fn request_ipi(&self, vector: u8) {
        let index = vector >> 5;
        let bit = 1u32 << (vector & 31);
        // Request the IPI via the IRR vector before signaling that an IPI has
        // been requested.
        self.ipi_irr[index as usize].fetch_or(bit, Ordering::Relaxed);
        self.ipi_pending.store(true, Ordering::Release);
    }

    pub fn request_nmi(&self) {
        self.nmi_pending.store(true, Ordering::Relaxed);
        self.ipi_pending.store(true, Ordering::Release);
    }

    pub fn ipi_pending(&self) -> bool {
        self.ipi_pending.swap(false, Ordering::Acquire)
    }

    pub fn ipi_irr_vector(&self, index: usize) -> u32 {
        self.ipi_irr[index].swap(0, Ordering::Relaxed)
    }

    pub fn nmi_pending(&self) -> bool {
        self.nmi_pending.swap(false, Ordering::Relaxed)
    }

    /// # Safety
    /// The caller is responsible for ensuring the correct synchronization of
    /// `IpiState` are followed.
    pub unsafe fn ipi_state(&self) -> &IpiState {
        &self.ipi_state
    }

    pub fn runqueue(&self) -> ReadLockGuardIrqSafe<'_, RunQueue> {
        self.runqueue.lock_read()
    }

    pub fn runqueue_mut(&self) -> WriteLockGuardIrqSafe<'_, RunQueue> {
        self.runqueue.lock_write()
    }
}

pub(crate) fn guest_vmsa_ref() -> LockGuard<'static, GuestVmsaRef> {
    this_cpu_shared().guest_vmsa.lock()
}

pub(crate) fn alloc_guest_vmsa() -> Result<PhysAddr, SvsmError> {
    let use_alternate_injection = init_apic_emulation()?;
    let mut vmsa = VmsaPage::new(RMPFlags::GUEST_VMPL)?;
    let paddr = vmsa.paddr();

    init_guest_vmsa(&mut vmsa, reset_ip(), use_alternate_injection);
    this_cpu_shared().update_guest_vmsa(paddr);
    let _ = VmsaPage::leak(vmsa);

    Ok(paddr)
}

fn clear_guest_mapping_slots(pgtable: &mut PageTable, slots: [VirtAddr; 2]) {
    for vaddr in slots {
        if pgtable.phys_addr(vaddr).is_ok() {
            pgtable.unmap_4k(vaddr);
            flush_tlb_global_percpu_page(vaddr, PageSize::Regular);
        }
    }
}

pub(crate) fn update_guest_mappings() -> Result<(), SvsmError> {
    // The active root and all task roots on this CPU share these PTEs.
    // Serialize page-table edits with local interrupt handlers.
    let _irq = IrqGuard::new();
    let cpu = this_cpu_shared();
    let mut locked = cpu.guest_vmsa.lock();
    let vmsa = locked.vmsa_phys();
    if locked.needs_update() {
        let caa = locked.caa_phys().map(|paddr| paddr.page_align());
        let slots = [
            percpu_vmsa_base(cpu.cpu_index()),
            percpu_caa_base(cpu.cpu_index()),
        ];
        with_pgtable_mut(|pgtable| {
            clear_guest_mapping_slots(pgtable, slots);
            for (vaddr, paddr) in slots.into_iter().zip([vmsa, caa]) {
                if let Some(paddr) = paddr
                    && let Err(err) = pgtable.map_4k(vaddr, paddr, PTEntryFlags::data(), false)
                {
                    clear_guest_mapping_slots(pgtable, slots);
                    return Err(err);
                }
            }
            Ok(())
        })?;
        locked.set_updated();
    }

    vmsa.map(|_| ()).ok_or(SvsmError::MissingVMSA)
}

#[cfg(all(test, test_in_svsm))]
#[test]
fn guest_mapping_slots_remap_and_clear() {
    use crate::mm::pagetable::with_pgtable;
    use crate::mm::{PageBox, virt_to_phys};
    use crate::platform::SVSM_PLATFORM;
    use crate::task::set_affinity;
    use bootdefs::platform::SvsmPlatformType;
    use core::ptr;

    if SVSM_PLATFORM.platform_type() != SvsmPlatformType::Native {
        return;
    }

    let first = PageBox::<[u8; PAGE_SIZE]>::try_new_zeroed().unwrap();
    let second = PageBox::<[u8; PAGE_SIZE]>::try_new_zeroed().unwrap();
    let first_phys = virt_to_phys(first.vaddr());
    let second_phys = virt_to_phys(second.vaddr());

    let original_cpu = this_cpu_shared().cpu_index();
    let cpu_count = PERCPU_AREAS.len();
    for cpu_index in 0..cpu_count {
        set_affinity(cpu_index);
        let cpu = this_cpu_shared();
        let vmsa_addr = percpu_vmsa_base(cpu_index);
        let caa_addr = percpu_caa_base(cpu_index);

        cpu.update_guest_vmsa_caa(first_phys, second_phys + 64);
        update_guest_mappings().unwrap();
        with_pgtable(|pgtable| {
            assert_eq!(pgtable.phys_addr(vmsa_addr).unwrap(), first_phys);
            assert_eq!(pgtable.phys_addr(caa_addr).unwrap(), second_phys);
            for guard in [
                vmsa_addr + PAGE_SIZE,
                vmsa_addr - PAGE_SIZE,
                caa_addr - PAGE_SIZE,
            ] {
                assert!(pgtable.phys_addr(guard).is_err());
            }
            if cpu_count > 1 {
                let other_cpu = (cpu_index + 1) % cpu_count;
                assert!(pgtable.phys_addr(percpu_vmsa_base(other_cpu)).is_err());
                assert!(pgtable.phys_addr(percpu_caa_base(other_cpu)).is_err());
            }
        });
        {
            let mut mappings = guest_vmsa_ref();
            assert_eq!(VirtAddr::from(ptr::from_mut(mappings.vmsa())), vmsa_addr);
            assert_eq!(
                VirtAddr::from(mappings.caa().unwrap().as_ptr()),
                caa_addr + 64
            );
        }

        cpu.update_guest_vmsa_caa(second_phys, first_phys);
        update_guest_mappings().unwrap();
        with_pgtable(|pgtable| {
            assert_eq!(pgtable.phys_addr(vmsa_addr).unwrap(), second_phys);
            assert_eq!(pgtable.phys_addr(caa_addr).unwrap(), first_phys);
        });

        cpu.clear_guest_vmsa_if_match(second_phys);
        assert!(matches!(
            update_guest_mappings(),
            Err(SvsmError::MissingVMSA)
        ));
        with_pgtable(|pgtable| {
            assert!(pgtable.phys_addr(vmsa_addr).is_err());
            assert_eq!(pgtable.phys_addr(caa_addr).unwrap(), first_phys);
        });

        guest_vmsa_ref().update_caa(None);
        assert!(matches!(
            update_guest_mappings(),
            Err(SvsmError::MissingVMSA)
        ));
        with_pgtable(|pgtable| assert!(pgtable.phys_addr(caa_addr).is_err()));
    }
    set_affinity(original_cpu);
}

// Expose the offset of critical shared per-CPU fields to assembly.
pub const PERCPU_SHARED_INDEX_OFFSET: usize = offset_of!(PerCpuShared, cpu_index);

#[derive(Debug, Clone, Copy)]
pub struct VmsaRegistryEntry {
    pub paddr: PhysAddr,
    pub caa: PhysAddr,
    pub cpu_index: usize,
    pub guest_owned: bool,
    pub in_use: bool,
}

impl VmsaRegistryEntry {
    pub const fn new(paddr: PhysAddr, caa: PhysAddr, cpu_index: usize, guest_owned: bool) -> Self {
        VmsaRegistryEntry {
            paddr,
            caa,
            cpu_index,
            guest_owned,
            in_use: false,
        }
    }
}

// PERCPU VMSAs to apic_id map
pub static PERCPU_VMSAS: PerCpuVmsas = PerCpuVmsas::new();

#[derive(Debug)]
pub struct PerCpuVmsas {
    vmsas: RWLock<Vec<VmsaRegistryEntry>>,
}

impl PerCpuVmsas {
    const fn new() -> Self {
        Self {
            vmsas: RWLock::new(Vec::new()),
        }
    }

    pub fn exists(&self, paddr: PhysAddr) -> bool {
        self.vmsas
            .lock_read()
            .iter()
            .any(|vmsa| vmsa.paddr == paddr || vmsa.caa == paddr)
    }

    pub fn vmsa_exists(&self, paddr: PhysAddr) -> bool {
        self.vmsas
            .lock_read()
            .iter()
            .any(|vmsa| vmsa.paddr == paddr && vmsa.in_use)
    }

    pub fn overlaps(&self, region: &MemoryRegion<PhysAddr>) -> bool {
        self.vmsas.lock_read().iter().any(|vmsa| {
            region.overlap(&MemoryRegion::new(vmsa.paddr, PAGE_SIZE))
                || region.overlap(&MemoryRegion::new(vmsa.caa, 8))
        })
    }

    pub fn register(
        &self,
        paddr: PhysAddr,
        caa: PhysAddr,
        cpu_index: usize,
        guest_owned: bool,
    ) -> Result<(), SvsmError> {
        let mut guard = self.vmsas.lock_write();
        let vmsa_region = MemoryRegion::new(paddr, PAGE_SIZE);
        let caa_region = MemoryRegion::new(caa, 8);
        if guard.iter().any(|vmsa| {
            let vr = MemoryRegion::new(vmsa.paddr, PAGE_SIZE);
            let cr = MemoryRegion::new(vmsa.caa, 8);
            vr.overlap(&vmsa_region)
                || vr.overlap(&caa_region)
                || cr.overlap(&vmsa_region)
                || cr.overlap(&caa_region)
        }) {
            return Err(SvsmError::InvalidAddress);
        }

        guard.push(VmsaRegistryEntry::new(paddr, caa, cpu_index, guest_owned));
        Ok(())
    }

    pub fn set_used(&self, paddr: PhysAddr) -> Option<usize> {
        self.vmsas
            .lock_write()
            .iter_mut()
            .find(|vmsa| vmsa.paddr == paddr && !vmsa.in_use)
            .map(|vmsa| {
                vmsa.in_use = true;
                vmsa.cpu_index
            })
    }

    pub fn remap_ca(&self, old_caa: PhysAddr, new_caa: PhysAddr) -> Result<(), SvsmError> {
        let mut guard = self.vmsas.lock_write();
        if guard.iter().any(|vmsa| {
            let r1 = MemoryRegion::new(vmsa.paddr, PAGE_SIZE);
            vmsa.caa == new_caa || r1.overlap(&MemoryRegion::new(new_caa, 8))
        }) {
            return Err(SvsmError::InvalidAddress);
        }
        guard
            .iter_mut()
            .find(|vmsa| vmsa.caa == old_caa)
            .map(|vmsa| {
                vmsa.caa = new_caa;
                new_caa
            });
        Ok(())
    }

    pub fn unregister(
        &self,
        paddr: PhysAddr,
        in_use: bool,
    ) -> Result<VmsaRegistryEntry, SvsmError> {
        let mut guard = self.vmsas.lock_write();
        let index = guard
            .iter()
            .position(|vmsa| vmsa.paddr == paddr && vmsa.in_use == in_use)
            .ok_or(SvsmError::InvalidParameter)?;

        if in_use {
            let vmsa = &guard[index];

            let target_cpu = PERCPU_AREAS.get_by_cpu_index(vmsa.cpu_index);
            target_cpu.clear_guest_vmsa_if_match(paddr);
        }

        Ok(guard.swap_remove(index))
    }
}

pub fn current_task() -> TaskPointer {
    this_cpu_shared().runqueue().current_task()
}

pub fn cpu_idle_loop(cpu_index: usize) {
    debug_assert_eq!(cpu_index, this_cpu_shared().cpu_index());

    loop {
        // Go idle
        scheduler_idle();

        // If idle was explicitly requested by another task, then schedule that
        // task to execute again in case it wants to perform processing as a
        // result of the wake from idle.
        let maybe_task = this_cpu_shared().runqueue_mut().wake_from_idle();
        if let Some(task) = maybe_task {
            wake_and_schedule_task(task);
        }

        // Execute any tasks that are currently runnable.
        schedule();
    }
}
