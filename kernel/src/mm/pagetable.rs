// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use crate::BIT_MASK;
use crate::address::{Address, PhysAddr, VirtAddr};
use crate::cpu::control_regs::{read_cr3, write_cr3};
use crate::cpu::idt::common::PageFaultError;
use crate::cpu::percpu::current_task;
use crate::cpu::registers::RFlags;
use crate::cpu::{flush_tlb_global_percpu, flush_tlb_global_sync};
use crate::error::SvsmError;
use crate::mm::{
    PGTABLE_LVL3_IDX_PTE_SELFMAP, PGTABLE_LVL3_IDX_SHARED, PGTABLE_LVL3_IDX_TEMP_SELFMAP, PageBox,
    SVSM_PTE_BASE, free_page_phys, virt_from_idx, virt_to_phys,
};
use crate::platform::SvsmPlatform;
use crate::types::{
    PAGE_SHIFT, PAGE_SHIFT_1G, PAGE_SHIFT_2M, PAGE_SIZE, PAGE_SIZE_1G, PAGE_SIZE_2M, PageSize,
};
use crate::utils::MemoryRegion;
use crate::utils::immut_after_init::{ImmutAfterInitCell, ImmutAfterInitResult};
use bitflags::bitflags;
use core::cmp;
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut, Index, IndexMut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};
use cpuarch::x86::CR0Flags;
use cpuarch::x86::CR4Flags;
use cpuarch::x86::EFERFlags;
use zerocopy::FromBytes;
use zerocopy::FromZeros;

percpu! {
    #[percpu_asm_symbol("__svsm_percpu_cr3")]
    static CR3: AtomicUsize = AtomicUsize::new(0);
    static PGTABLE: AtomicPtr<PageTable>;
}

/// Install the initial paging root for the current CPU after loading its
/// per-CPU area.
pub(crate) fn init_percpu_pgtable(pgtable: &'static mut PageTable) {
    let pgtbl = VirtAddr::from(core::ptr::from_ref(pgtable));
    assert!(PGTABLE.init(AtomicPtr::new(pgtable)).is_ok());
    CR3.with(|cr3| cr3.store(virt_to_phys(pgtbl).into(), Ordering::Relaxed));
}

/// Load the initial paging root for the current CPU.
///
/// # Safety
/// The initial page table must map all memory required by the current execution
/// environment, including its stack and descriptor tables.
pub(crate) unsafe fn load_initial_pgtable() {
    // SAFETY: The caller guarantees that the initial page table maps the
    // current execution environment.
    unsafe { initial_pgtable().load() };
}

/// Run callback `f` with an immutable reference to the currently active page table.
pub fn with_pgtable<F, R>(f: F) -> R
where
    F: FnOnce(&ActivePageTable) -> R,
{
    if read_cr3().bits() == CR3.with(|cr3| cr3.load(Ordering::Relaxed)) {
        // SAFETY: the active CR3 matches the per-CPU page table.
        f(unsafe { initial_pgtable().as_active() })
    } else {
        let task = current_task();
        let pgtable = task.page_table.lock_read();
        // SAFETY: if CR3 does not match, the current task page table is active.
        f(unsafe { pgtable.as_active() })
    }
}

/// Run callback `f` with a mutable reference to the currently active page table.
pub fn with_pgtable_mut<F, R>(f: F) -> R
where
    F: FnOnce(&mut ActivePageTable) -> R,
{
    if read_cr3().bits() == CR3.with(|cr3| cr3.load(Ordering::Relaxed)) {
        // SAFETY: the active CR3 matches the per-CPU page table.
        f(unsafe { initial_pgtable().as_active_mut() })
    } else {
        let task = current_task();
        let mut pgtable = task.page_table.lock_write();
        // SAFETY: if CR3 does not match, the current task page table is active.
        f(unsafe { pgtable.as_active_mut() })
    }
}

/// Returns the initial page table for this CPU. Note this page table is
/// no longer active after switching to task context.
fn initial_pgtable() -> &'static mut PageTable {
    // SAFETY: `PGTABLE` is initialized once with the pointer to this
    // processor's paging root. The page table is CPU-local, and callers
    // serialize mutable access to it.
    unsafe {
        PGTABLE
            .with(|pgtbl| pgtbl.load(Ordering::Relaxed))
            .as_mut()
            .unwrap()
    }
}

/// Return a new page table. The new page table will be empty, except
/// for the shared portion of the virtual address space.
pub fn new_pgtable() -> Result<PageBox<PageTable>, SvsmError> {
    initial_pgtable().clone_shared()
}

/// Number of entries in a page table (4KB/8B).
pub const ENTRY_COUNT: usize = 512;

/// Mask for private page table entry.
static PRIVATE_PTE_MASK: ImmutAfterInitCell<usize> = ImmutAfterInitCell::uninit();

/// Mask for shared page table entry.
static SHARED_PTE_MASK: ImmutAfterInitCell<usize> = ImmutAfterInitCell::uninit();

/// Maximum physical address supported by the system.
static MAX_PHYS_ADDR: ImmutAfterInitCell<u64> = ImmutAfterInitCell::uninit();

/// Maximum physical address bits supported by the system.
static PHYS_ADDR_SIZE: ImmutAfterInitCell<u32> = ImmutAfterInitCell::uninit();

/// Physical address for the Launch VMSA (Virtual Machine Saving Area).
pub const LAUNCH_VMSA_ADDR: PhysAddr = PhysAddr::new(0xFFFFFFFFF000);

/// Feature mask for page table entry flags.
static FEATURE_MASK: ImmutAfterInitCell<PTEntryFlags> = ImmutAfterInitCell::uninit();

/// Initializes paging settings.
pub fn paging_init(platform: &dyn SvsmPlatform, suppress_global: bool) -> ImmutAfterInitResult<()> {
    init_encrypt_mask(platform)?;

    let mut feature_mask = PTEntryFlags::all();
    if suppress_global {
        feature_mask.remove(PTEntryFlags::GLOBAL);
    }
    FEATURE_MASK.init(feature_mask)
}

/// Initializes the encrypt mask.
fn init_encrypt_mask(platform: &dyn SvsmPlatform) -> ImmutAfterInitResult<()> {
    let masks = platform.get_page_encryption_masks();

    PRIVATE_PTE_MASK.init(masks.private_pte_mask)?;
    SHARED_PTE_MASK.init(masks.shared_pte_mask)?;

    let guest_phys_addr_size = (masks.phys_addr_sizes >> 16) & 0xff;
    let host_phys_addr_size = masks.phys_addr_sizes & 0xff;
    let phys_addr_size = if guest_phys_addr_size == 0 {
        // When [GuestPhysAddrSize] is zero, refer to the PhysAddrSize field
        // for the maximum guest physical address size.
        // - APM3, E.4.7 Function 8000_0008h - Processor Capacity Parameters and Extended Feature Identification
        host_phys_addr_size
    } else {
        guest_phys_addr_size
    };

    PHYS_ADDR_SIZE.init(phys_addr_size)?;

    // If the C-bit is a physical address bit however, the guest physical
    // address space is effectively reduced by 1 bit.
    // - APM2, 15.34.6 Page Table Support
    let effective_phys_addr_size = cmp::min(masks.addr_mask_width, phys_addr_size);

    let max_addr = 1 << effective_phys_addr_size;
    MAX_PHYS_ADDR.init(max_addr)
}

/// Returns the private encrypt mask value.
pub fn private_pte_mask() -> usize {
    *PRIVATE_PTE_MASK
}

/// Returns the shared encrypt mask value.
fn shared_pte_mask() -> usize {
    *SHARED_PTE_MASK
}

/// Returns the exclusive end of the physical address space.
pub fn max_phys_addr() -> PhysAddr {
    PhysAddr::from(*MAX_PHYS_ADDR)
}

/// Returns the supported flags considering the feature mask.
fn supported_flags(flags: PTEntryFlags) -> PTEntryFlags {
    flags & *FEATURE_MASK
}

/// Set address as shared via mask.
fn make_shared_address(paddr: PhysAddr) -> PhysAddr {
    (strip_confidentiality_bits(paddr).bits() | shared_pte_mask()).into()
}

/// Set address as private via mask.
pub fn make_private_address(paddr: PhysAddr) -> PhysAddr {
    (strip_shared_address_bits(paddr).bits() | private_pte_mask()).into()
}

// Returns true if the address is shared.
fn is_shared(paddr: PhysAddr) -> bool {
    paddr == make_shared_address(paddr)
}

fn strip_confidentiality_bits(paddr: PhysAddr) -> PhysAddr {
    (paddr.bits() & !private_pte_mask()).into()
}

fn strip_shared_address_bits(paddr: PhysAddr) -> PhysAddr {
    (paddr.bits() & !shared_pte_mask()).into()
}

bitflags! {
    #[derive(Copy, Clone, Debug, Default)]
    pub struct PTEntryFlags: u64 {
        const PRESENT       = 1 << 0;
        const WRITABLE      = 1 << 1;
        const USER      = 1 << 2;
        const ACCESSED      = 1 << 5;
        const DIRTY     = 1 << 6;
        const HUGE      = 1 << 7;
        const GLOBAL        = 1 << 8;
        const NX        = 1 << 63;
    }
}

impl PTEntryFlags {
    pub fn exec() -> Self {
        Self::PRESENT | Self::GLOBAL | Self::ACCESSED
    }

    pub fn data() -> Self {
        Self::PRESENT | Self::GLOBAL | Self::WRITABLE | Self::NX | Self::ACCESSED | Self::DIRTY
    }

    pub fn data_ro() -> Self {
        Self::PRESENT | Self::GLOBAL | Self::NX | Self::ACCESSED
    }

    pub fn task_exec() -> Self {
        Self::PRESENT | Self::ACCESSED
    }

    pub fn task_data() -> Self {
        Self::PRESENT | Self::WRITABLE | Self::NX | Self::ACCESSED | Self::DIRTY
    }

    pub fn task_data_ro() -> Self {
        Self::PRESENT | Self::NX | Self::ACCESSED
    }
}

/// Represents paging mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingMode {
    // Paging mode is disabled
    NoPaging,
    // 32bit legacy paging mode
    NonPAE,
    // 32bit PAE paging mode
    PAE,
    // 4 level paging mode
    PML4,
    // 5 level paging mode
    PML5,
}

impl PagingMode {
    pub fn new(efer: EFERFlags, cr0: CR0Flags, cr4: CR4Flags) -> Self {
        if !cr0.contains(CR0Flags::PG) {
            // Paging is disabled
            PagingMode::NoPaging
        } else if efer.contains(EFERFlags::LMA) {
            // Long mode is activated
            if cr4.contains(CR4Flags::LA57) {
                PagingMode::PML5
            } else {
                PagingMode::PML4
            }
        } else if cr4.contains(CR4Flags::PAE) {
            // PAE mode
            PagingMode::PAE
        } else {
            // Non PAE mode
            PagingMode::NonPAE
        }
    }
}

/// Represents a page table entry.
#[repr(C)]
#[derive(Copy, Clone, Debug, FromBytes)]
pub struct PTEntry(PhysAddr);

impl PTEntry {
    /// Check if the page table entry is clear (null).
    pub fn is_clear(&self) -> bool {
        self.0.is_null()
    }

    /// Clear the page table entry, returning its previous value.
    pub fn clear(&mut self) -> Self {
        core::mem::replace(self, Self(PhysAddr::null()))
    }

    /// Check if the page table entry is present.
    pub fn present(&self) -> bool {
        self.flags().contains(PTEntryFlags::PRESENT)
    }

    /// Check if the page table entry is huge.
    pub fn huge(&self) -> bool {
        self.flags().contains(PTEntryFlags::HUGE)
    }

    /// Check if the page table entry is writable.
    pub fn writable(&self) -> bool {
        self.flags().contains(PTEntryFlags::WRITABLE)
    }

    /// Check if the page table entry is NX (no-execute).
    pub fn nx(&self) -> bool {
        self.flags().contains(PTEntryFlags::NX)
    }

    /// Check if the page table entry is user-accessible.
    pub fn user(&self) -> bool {
        self.flags().contains(PTEntryFlags::USER)
    }

    /// Check if the page table entry is global.
    pub fn global(&self) -> bool {
        self.flags().contains(PTEntryFlags::GLOBAL)
    }

    /// Check if the page table entry has reserved bits set.
    pub fn has_reserved_bits(&self, pm: PagingMode, level: usize) -> bool {
        let reserved_mask = match pm {
            PagingMode::NoPaging => unreachable!("NoPaging does not have page table"),
            PagingMode::NonPAE => {
                match level {
                    // No reserved bits in 4k PTE.
                    0 => 0,
                    1 => {
                        if self.huge() {
                            // Bit21 is reserved in 4M PDE.
                            BIT_MASK!(21, 21)
                        } else {
                            // No reserved bits in PDE.
                            0
                        }
                    }
                    _ => unreachable!("Invalid NonPAE page table level"),
                }
            }
            PagingMode::PAE => {
                // Bit62 ~ MAXPHYSADDR are reserved for each
                // level in PAE page table.
                BIT_MASK!(62, *PHYS_ADDR_SIZE)
                    | match level {
                        // No additional reserved bits in 4k PTE.
                        0 => 0,
                        1 => {
                            if self.huge() {
                                // Bit20 ~ Bit13 are reserved in 2M PDE.
                                BIT_MASK!(20, 13)
                            } else {
                                // No additional reserved bits in PDE.
                                0
                            }
                        }
                        // Bit63 and Bit8 ~ Bit5 are reserved in PDPTE.
                        2 => BIT_MASK!(63, 63) | BIT_MASK!(8, 5),
                        _ => unreachable!("Invalid PAE page table level"),
                    }
            }
            PagingMode::PML4 | PagingMode::PML5 => {
                // Bit51 ~ MAXPHYSADDR are reserved for each level
                // in PML4 and PML5 page table.
                let common = if *PHYS_ADDR_SIZE > 51 {
                    0
                } else {
                    // Remove the encryption mask bit as this bit is not reserved
                    BIT_MASK!(51, *PHYS_ADDR_SIZE)
                        & !((shared_pte_mask() | private_pte_mask()) as u64)
                };

                common
                    | match level {
                        // No additional reserved bits in 4k PTE.
                        0 => 0,
                        1 => {
                            if self.huge() {
                                // Bit20 ~ Bit13 are reserved in 2M PDE.
                                BIT_MASK!(20, 13)
                            } else {
                                // No additional reserved bits in PDE.
                                0
                            }
                        }
                        2 => {
                            if self.huge() {
                                // Bit29 ~ Bit13 are reserved in 1G PDPTE.
                                BIT_MASK!(29, 13)
                            } else {
                                // No additional reserved bits in PDPTE.
                                0
                            }
                        }
                        // Bit8 ~ Bit7 are reserved in PML4E.
                        3 => BIT_MASK!(8, 7),
                        4 => {
                            if pm == PagingMode::PML4 {
                                unreachable!("Invalid PML4 page table level");
                            } else {
                                // Bit8 ~ Bit7 are reserved in PML5E.
                                BIT_MASK!(8, 7)
                            }
                        }
                        _ => unreachable!("Invalid PML4/PML5 page table level"),
                    }
            }
        };

        self.raw() & reserved_mask != 0
    }

    /// Get the raw bits (`u64`) of the page table entry.
    pub fn raw(&self) -> u64 {
        self.0.bits() as u64
    }

    /// Get the flags of the page table entry.
    pub fn flags(&self) -> PTEntryFlags {
        PTEntryFlags::from_bits_truncate(self.0.bits() as u64)
    }

    /// Set the page table entry with the specified address and flags.
    pub fn set_unrestricted(&mut self, addr: PhysAddr, flags: PTEntryFlags) {
        let addr = addr.bits() as u64;
        assert_eq!(addr & !0x000f_ffff_ffff_f000, 0);
        self.0 = PhysAddr::from(addr | flags.bits());
    }

    /// Set the page table entry with the specified address, with flags
    /// constrained to the supported feature flags.
    pub fn set(&mut self, addr: PhysAddr, flags: PTEntryFlags) {
        self.set_unrestricted(addr, supported_flags(flags));
    }

    /// Inserts the private address mask if the page is present.
    pub fn make_private_if_present(&mut self) {
        if self.present() {
            self.0 = make_private_address(self.0);
        }
    }

    /// Get the address from the page table entry, including the shared bit.
    pub fn page_frame(&self) -> PhysAddr {
        let addr = PhysAddr::from(self.0.bits() & 0x000f_ffff_ffff_f000);
        strip_confidentiality_bits(addr)
    }

    /// Get the address from the page table entry, excluding the C/shared bit.
    pub fn address(&self) -> PhysAddr {
        strip_shared_address_bits(self.page_frame())
    }

    /// Read a page table entry from the specified virtual address.
    ///
    /// # Safety
    ///
    /// Reads from an arbitrary virtual address, making this essentially a
    /// raw pointer read.  The caller must be certain to calculate the correct
    /// address.
    pub unsafe fn read_pte(vaddr: VirtAddr) -> Self {
        // SAFETY: When the methods safety requirements are met, the raw
        // pointer read is safe.
        unsafe { *vaddr.as_ptr::<Self>() }
    }
}

/// A pagetable page with multiple entries.
#[repr(C)]
#[derive(Debug, FromBytes)]
pub struct PTPage {
    entries: [PTEntry; ENTRY_COUNT],
}

impl PTPage {
    /// Allocates a zeroed pagetable page and returns a `PageBox` containing
    /// the allocation.
    ///
    /// # Errors
    ///
    /// Returns [`SvsmError`] if the page cannot be allocated.
    pub fn alloc_box() -> Result<PageBox<Self>, SvsmError> {
        PageBox::try_new_zeroed()
    }

    /// Allocates a zeroed pagetable page and returns a mutable reference to
    /// it, plus its physical address.
    ///
    /// # Errors
    ///
    /// Returns [`SvsmError`] if the page cannot be allocated.
    fn alloc() -> Result<(&'static mut Self, PhysAddr), SvsmError> {
        let page = Self::alloc_box()?;
        let paddr = virt_to_phys(page.vaddr());
        Ok((PageBox::leak(page), paddr))
    }

    /// Generates a `PTPage` from a virtual address.
    /// # Safety
    /// The caller must ensure that the virtual address is a valid page table.
    pub unsafe fn from_vaddr(vaddr: VirtAddr) -> &'static mut Self {
        // SAFETY: the caller guarantees the correctness of the virtual
        // address.
        unsafe { &mut *vaddr.as_mut_ptr::<PTPage>() }
    }
}

/// Can be used to access page table entries by index.
impl Index<usize> for PTPage {
    type Output = PTEntry;

    fn index(&self, index: usize) -> &PTEntry {
        &self.entries[index]
    }
}

/// Can be used to modify page table entries by index.
impl IndexMut<usize> for PTPage {
    fn index_mut(&mut self, index: usize) -> &mut PTEntry {
        &mut self.entries[index]
    }
}

/// A struct representing an immutable reference to a PTE at a particular
/// level in the page table hierarchy.
#[derive(Debug)]
pub struct Mapping<'a> {
    level: usize,
    entry: &'a PTEntry,
}

impl<'a> Mapping<'a> {
    const fn new(entry: &'a PTEntry, level: usize) -> Self {
        Self { entry, level }
    }
}

/// A struct representing a mutable reference to a PTE at a particular
/// level in the page table hierarchy.
#[derive(Debug)]
pub struct MappingMut<'a> {
    level: usize,
    entry: &'a mut PTEntry,
}

impl<'a> MappingMut<'a> {
    const fn new(entry: &'a mut PTEntry, level: usize) -> Self {
        Self { entry, level }
    }
}

/// A physical address within a page frame
#[derive(Clone, Copy, Debug)]
pub enum PageFrame {
    Size4K(PhysAddr),
    Size2M(PhysAddr),
    Size1G(PhysAddr),
}

impl PageFrame {
    /// Get the address from the page frame, including the shared bit.
    pub fn page_frame(&self) -> PhysAddr {
        let paddr = match *self {
            Self::Size4K(pa) => pa,
            Self::Size2M(pa) => pa,
            Self::Size1G(pa) => pa,
        };
        strip_confidentiality_bits(paddr)
    }

    /// Get the address from the page frame, excluding the C/shared bit.
    pub fn address(&self) -> PhysAddr {
        strip_shared_address_bits(self.page_frame())
    }

    pub fn size(&self) -> usize {
        match self {
            Self::Size4K(_) => PAGE_SIZE,
            Self::Size2M(_) => PAGE_SIZE_2M,
            Self::Size1G(_) => PAGE_SIZE_1G,
        }
    }

    pub fn start(&self) -> PhysAddr {
        let end = self.address().bits() & !(self.size() - 1);
        end.into()
    }

    pub fn end(&self) -> PhysAddr {
        self.start() + self.size()
    }
}

/// The self-map a given [`ActivePageTable`] is reachable through.
pub trait ActiveState {
    /// Top-level index of the self-map entry.
    const SELFMAP_IDX: usize;
}

/// The page table currently loaded in CR3, reachable through its own self-map.
#[derive(Debug)]
pub struct Active;

impl ActiveState for Active {
    const SELFMAP_IDX: usize = PGTABLE_LVL3_IDX_PTE_SELFMAP;
}

/// An inactive page table subtree temporarily mapped through the temporary
/// self-map (see [`SelfMapGuard`]).
#[derive(Debug)]
pub struct TempActive;

impl ActiveState for TempActive {
    const SELFMAP_IDX: usize = PGTABLE_LVL3_IDX_TEMP_SELFMAP;
}

/// A page table subtree populated in the page table currently loaded in CR3,
/// and therefore reachable through the canonical self-map (see
/// [`SelfMapGuard`]). Unlike [`Active`], this does not represent a full page
/// table.
#[derive(Debug)]
pub struct Loaded;

impl ActiveState for Loaded {
    const SELFMAP_IDX: usize = PGTABLE_LVL3_IDX_PTE_SELFMAP;
}

/// A [`PageTable`] reachable through a self-map `S`. This allows walking the
/// hierarchy without the direct map, which is only possible while the page
/// table is mapped through the self-map.
#[repr(transparent)]
#[derive(Debug)]
pub struct ActivePageTable<S: ActiveState = Active> {
    inner: PTPage,
    _state: PhantomData<S>,
}

impl Deref for ActivePageTable<Active> {
    type Target = PageTable;

    fn deref(&self) -> &Self::Target {
        // SAFETY: `PageTable` is `repr(C)` over a single `PTPage`, and for the
        // active table `inner` is the top-level (PML4) page, so it is a valid
        // `PageTable`.
        unsafe { &*core::ptr::from_ref(&self.inner).cast() }
    }
}

impl DerefMut for ActivePageTable<Active> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: see `deref()`.
        unsafe { &mut *core::ptr::from_mut(&mut self.inner).cast() }
    }
}

/// Page table structure containing a root page with multiple entries.
#[repr(C)]
#[derive(Debug, FromZeros)]
pub struct PageTable {
    root: PTPage,
}

impl PageTable {
    /// Reinterpret this page table as the active page table.
    ///
    /// # Safety
    ///
    /// The caller must ensure that this page table is currently loaded in CR3.
    pub unsafe fn as_active(&self) -> &ActivePageTable<Active> {
        // `PageTable` and `ActivePageTable` must have identical layouts.
        const _: () = {
            assert!(size_of::<ActivePageTable<Active>>() == size_of::<PageTable>());
            assert!(align_of::<ActivePageTable<Active>>() == align_of::<PageTable>());
        };
        // SAFETY: `ActivePageTable` is a `repr(transparent)` wrapper over
        // `PageTable`, so the cast is valid.
        unsafe { &*core::ptr::from_ref(self).cast() }
    }

    /// Reinterpret this page table as the active page table.
    ///
    /// # Safety
    ///
    /// The caller must ensure that this page table is currently loaded in CR3.
    pub unsafe fn as_active_mut(&mut self) -> &mut ActivePageTable<Active> {
        // SAFETY: `ActivePageTable` is a `repr(transparent)` wrapper over
        // `PageTable`, so the cast is valid.
        unsafe { &mut *core::ptr::from_mut(self).cast() }
    }

    /// Load the current page table into the CR3 register.
    ///
    /// # Safety
    ///
    /// The caller must ensure to take other actions to make sure a memory safe
    /// execution state is warranted (e.g. changing the stack and register state)
    pub unsafe fn load(&self) {
        // SAFETY: demanded to the caller
        unsafe {
            write_cr3(self.cr3_value());
        }
    }

    /// Get the CR3 register value for the current page table.
    pub fn cr3_value(&self) -> PhysAddr {
        let pgtable = VirtAddr::from(self as *const Self);
        virt_to_phys(pgtable)
    }

    /// Allocate a new page table root.
    ///
    /// # Errors
    /// Returns [`SvsmError`] if the page cannot be allocated.
    pub fn allocate_new() -> Result<PageBox<Self>, SvsmError> {
        let mut pgtable: PageBox<Self> = PageBox::try_new_zeroed()?;
        let paddr = virt_to_phys(pgtable.vaddr());

        // Set the self-map entry.
        let entry = &mut pgtable.root[PGTABLE_LVL3_IDX_PTE_SELFMAP];
        let flags = PTEntryFlags::PRESENT
            | PTEntryFlags::WRITABLE
            | PTEntryFlags::ACCESSED
            | PTEntryFlags::DIRTY
            | PTEntryFlags::NX;
        entry.set(make_private_address(paddr), flags);

        Ok(pgtable)
    }

    /// Clone the shared part of the page table; excluding the private
    /// parts.
    ///
    /// # Errors
    /// Returns [`SvsmError`] if the page cannot be allocated.
    pub fn clone_shared(&self) -> Result<PageBox<PageTable>, SvsmError> {
        let mut pgtable = Self::allocate_new()?;
        pgtable.root.entries[PGTABLE_LVL3_IDX_SHARED] = self.root.entries[PGTABLE_LVL3_IDX_SHARED];
        Ok(pgtable)
    }

    /// Copy an entry `entry` from another [`PageTable`].
    pub fn copy_entry(&mut self, other: &Self, entry: usize) {
        self.root.entries[entry] = other.root.entries[entry];
    }

    /// Computes the index within a page table at the given level for a
    /// virtual address `vaddr`.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address to compute the index for.
    ///
    /// # Returns
    /// The index within the page table.
    pub fn index<const L: usize>(vaddr: VirtAddr) -> usize {
        vaddr.to_pgtbl_idx::<L>()
        //vaddr.bits() >> (12 + L * 9) & 0x1ff
    }

    /// A non-const version of [`Self::index()`].
    fn index_at(vaddr: VirtAddr, level: usize) -> usize {
        vaddr.bits() >> (12 + level * 9) & 0x1ff
    }

    /// Calculate the virtual address of a PTE in the self-map, which maps a
    /// specified virtual address.
    ///
    /// # Parameters
    /// - `vaddr': The virtual address whose PTE should be located.
    ///
    /// # Returns
    /// The virtual address of the PTE.
    fn get_pte_address(vaddr: VirtAddr) -> VirtAddr {
        SVSM_PTE_BASE + ((usize::from(vaddr) & 0x0000_FFFF_FFFF_F000) >> 9)
    }

    /// Perform a virtual to physical translation using the self-map.
    ///
    /// # Parameters
    /// - `vaddr': The virtual address to translate.
    ///
    /// # Returns
    /// Some(PageFrame) if the virtual address is valid.
    /// None if the virtual address is not valid.
    pub fn virt_to_frame(vaddr: VirtAddr) -> Option<PageFrame> {
        // Calculate the virtual addresses of each level of the paging
        // hierarchy in the self-map.
        let pte_addr = Self::get_pte_address(vaddr);
        let pde_addr = Self::get_pte_address(pte_addr);
        let pdpe_addr = Self::get_pte_address(pde_addr);
        let pml4e_addr = Self::get_pte_address(pdpe_addr);

        // SAFETY: Check each entry in the paging hierarchy to determine
        // whether this address is mapped.  Because the hierarchy is read from
        // the top down using self-map addresses that were calculated
        // correctly, the reads are safe to perform.
        let pml4e = unsafe { PTEntry::read_pte(pml4e_addr) };
        if !pml4e.present() {
            return None;
        }

        // There is no need to check for a large page in the PML4E because
        // the architecture does not support the large bit at the top-level
        // entry.  If a large page is detected at a lower level of the
        // hierarchy, the low bits from the virtual address must be combined
        // with the physical address from the PDE/PDPE.

        // SAFETY: The PML4E was checked to be present, so the PDPE exists and
        // can be read safely.
        let pdpe = unsafe { PTEntry::read_pte(pdpe_addr) };
        if !pdpe.present() {
            return None;
        }
        if pdpe.huge() {
            let pa = pdpe.page_frame() + (usize::from(vaddr) & 0x3FFF_FFFF);
            return Some(PageFrame::Size1G(pa));
        }

        // SAFETY: The PDPE was checked to be present and not to be a huge
        // page. So the PDE exists and can be read safely.
        let pde = unsafe { PTEntry::read_pte(pde_addr) };
        if !pde.present() {
            return None;
        }
        if pde.huge() {
            let pa = pde.page_frame() + (usize::from(vaddr) & 0x001F_FFFF);
            return Some(PageFrame::Size2M(pa));
        }

        // SAFETY: The PDE was checked to be present and not to be a huge
        // page. So the PTE exists and can be read safely.
        let pte = unsafe { PTEntry::read_pte(pte_addr) };
        if pte.present() {
            let pa = pte.page_frame() + (usize::from(vaddr) & 0xFFF);
            Some(PageFrame::Size4K(pa))
        } else {
            None
        }
    }

    /// In x86_64, effective permission = parent perm & children perm.
    /// parent flags is constant: present, writable, user-accessible.
    /// ACCESSED & DIRTY => prevent future hardware mutations.
    fn parent_flags() -> PTEntryFlags {
        PTEntryFlags::PRESENT
            | PTEntryFlags::WRITABLE
            | PTEntryFlags::USER
            | PTEntryFlags::ACCESSED
            | PTEntryFlags::DIRTY
    }

    fn alloc_intermediate_ptes(
        mapping: MappingMut<'_>,
        vaddr: VirtAddr,
        size: PageSize,
    ) -> MappingMut<'_> {
        let level = mapping.level;
        let mut entry = mapping.entry;

        for lvl in (1..=level).rev() {
            if entry.present() || (lvl == 1 && size == PageSize::Huge) {
                return MappingMut::new(entry, lvl);
            }

            let Ok((page, paddr)) = PTPage::alloc() else {
                return MappingMut::new(entry, lvl);
            };

            entry.set(make_private_address(paddr), Self::parent_flags());
            let idx = Self::index_at(vaddr, lvl - 1);
            entry = &mut page[idx];
        }

        MappingMut::new(entry, 0)
    }
}

impl<S: ActiveState> ActivePageTable<S> {
    /// Self-map virtual address of the PTE that maps `vaddr`.
    fn get_pte_address(vaddr: VirtAddr) -> VirtAddr {
        virt_from_idx(S::SELFMAP_IDX) + ((usize::from(vaddr) & 0x0000_FFFF_FFFF_F000) >> 9)
    }

    /// Walk the hierarchy through the self-map and return the self-map address
    /// of the mapping for `vaddr` (the first non-present or huge entry, or the
    /// leaf PTE) together with its level.
    fn walk(vaddr: VirtAddr) -> (VirtAddr, usize) {
        let pte_addr = Self::get_pte_address(vaddr);
        let pde_addr = Self::get_pte_address(pte_addr);
        let pdpe_addr = Self::get_pte_address(pde_addr);
        let pml4e_addr = Self::get_pte_address(pdpe_addr);

        let addrs = [pte_addr, pde_addr, pdpe_addr, pml4e_addr];
        for (level, addr) in addrs.into_iter().enumerate().skip(1).rev() {
            // SAFETY: the hierarchy is read top-down through correctly computed
            // self-map addresses, so each present level guarantees the next can
            // be read.
            let entry = unsafe { PTEntry::read_pte(addr) };
            let is_huge = (level == 1 || level == 2) && entry.huge();
            if !entry.present() || is_huge {
                return (addr, level);
            }
        }

        (pte_addr, 0)
    }

    fn walk_addr(&self, vaddr: VirtAddr) -> Mapping<'_> {
        let (addr, level) = Self::walk(vaddr);
        // SAFETY: the self-map address is valid for the active page table; the
        // shared borrow of `self` prevents concurrent mutation of the entry.
        Mapping::new(unsafe { &*addr.as_ptr() }, level)
    }

    // The `&mut self` borrow is required for soundness even though the body
    // does not write through `self`: the returned entry aliases page-table
    // memory reachable through `self` via the self-map, so exclusive access
    // must be held. clippy cannot see this alias.
    #[allow(clippy::needless_pass_by_ref_mut)]
    fn walk_addr_mut(&mut self, vaddr: VirtAddr) -> MappingMut<'_> {
        let (addr, level) = Self::walk(vaddr);
        // SAFETY: as in `walk_addr`; the exclusive borrow of `self` prevents
        // aliasing of the returned entry.
        MappingMut::new(unsafe { &mut *addr.as_mut_ptr() }, level)
    }

    /// Returns a pointer to the PML4 page reachable through the self-map `S`.
    fn pml4_ptr() -> *mut PTPage {
        Self::pdp_ptr(S::SELFMAP_IDX)
    }

    /// Returns a pointer to the PDP page referenced by top-level entry `idx`,
    /// reachable through the self-map `S`.
    fn pdp_ptr(idx: usize) -> *mut PTPage {
        let s = S::SELFMAP_IDX;
        VirtAddr::new((s << 39) | (s << 30) | (s << 21) | (idx << 12)).as_mut_ptr()
    }

    /// Allocates a page table entry for the given virtual address and
    /// the given page size.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address for which to allocate the PTE.
    ///
    /// # Returns
    /// A `MappingMut` representing the allocated or existing PTE for the address.
    fn alloc_pte(&mut self, vaddr: VirtAddr, size: PageSize) -> MappingMut<'_> {
        let m = self.walk_addr_mut(vaddr);
        PageTable::alloc_intermediate_ptes(m, vaddr, size)
    }

    /// Splits a 2MB page into 4KB pages.
    ///
    /// # Parameters
    /// - `entry`: The 2M page table entry to split.
    ///
    /// # Returns
    /// A result indicating success or an error [`SvsmError`] in failure.
    fn do_split_4k(entry: &mut PTEntry) -> Result<(), SvsmError> {
        let (page, paddr) = PTPage::alloc()?;
        let mut flags = entry.flags();

        assert!(flags.contains(PTEntryFlags::HUGE));

        let addr_2m = PhysAddr::from(entry.address().bits() & 0x000f_ffff_fff0_0000);

        flags.remove(PTEntryFlags::HUGE);

        // Prepare PTE leaf page
        for (i, e) in page.entries.iter_mut().enumerate() {
            let addr_4k = addr_2m + (i * PAGE_SIZE);
            e.clear();
            e.set(make_private_address(addr_4k), flags);
        }

        entry.set(make_private_address(paddr), flags);

        flush_tlb_global_sync();

        Ok(())
    }

    /// Splits a page into 4KB pages if it is part of a larger mapping.
    ///
    /// # Parameters
    /// - `mapping`: The mapping to split.
    ///
    /// # Returns
    /// A result indicating success or an error [`SvsmError`].
    fn split_4k(mapping: MappingMut<'_>) -> Result<(), SvsmError> {
        match mapping.level {
            0 => Ok(()),
            1 => Self::do_split_4k(mapping.entry),
            _ => Err(SvsmError::Mem),
        }
    }

    fn make_pte_shared(entry: &mut PTEntry) {
        let flags = entry.flags();
        let addr = entry.address();

        // entry.address() returned with c-bit clear already
        entry.set(make_shared_address(addr), flags);
    }

    fn make_pte_private(entry: &mut PTEntry) {
        let flags = entry.flags();
        let addr = entry.address();

        // entry.address() returned with c-bit clear already
        entry.set(make_private_address(addr), flags);
    }

    fn set_pte_visibility_4k(&mut self, vaddr: VirtAddr, shared: bool) -> Result<(), SvsmError> {
        let mapping = self.walk_addr_mut(vaddr);
        Self::split_4k(mapping)?;

        let mapping = self.walk_addr_mut(vaddr);
        if mapping.level != 0 {
            return Err(SvsmError::Mem);
        }

        match shared {
            true => Self::make_pte_shared(mapping.entry),
            false => Self::make_pte_private(mapping.entry),
        }
        Ok(())
    }

    /// Sets the shared state for a 4KB page.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address of the page.
    ///
    /// # Returns
    /// A result indicating success or an error [`SvsmError`] if the
    /// operation fails.
    pub fn set_shared_4k(&mut self, vaddr: VirtAddr) -> Result<(), SvsmError> {
        self.set_pte_visibility_4k(vaddr, true)
    }

    /// Sets the encryption state for a 4KB page.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address of the page.
    ///
    /// # Returns
    /// A result indicating success or an error [`SvsmError`].
    pub fn set_encrypted_4k(&mut self, vaddr: VirtAddr) -> Result<(), SvsmError> {
        self.set_pte_visibility_4k(vaddr, false)
    }

    /// Maps a 2MB page.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address to map.
    /// - `paddr`: The physical address to map to.
    /// - `flags`: The flags to apply to the mapping.
    /// - `shared`: Indicates whether the mapping is shared.
    ///
    /// # Returns
    /// A result indicating success or failure ([`SvsmError`]).
    ///
    /// # Panics
    /// Panics if either `vaddr` or `paddr` is not aligned to a 2MB boundary.
    pub fn map_2m(
        &mut self,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        assert!(vaddr.is_aligned(PAGE_SIZE_2M));
        assert!(paddr.is_aligned(PAGE_SIZE_2M));

        let mapping = self.alloc_pte(vaddr, PageSize::Huge);
        let addr = if !shared {
            make_private_address(paddr)
        } else {
            make_shared_address(paddr)
        };

        if mapping.level == 1 {
            mapping.entry.set(addr, flags | PTEntryFlags::HUGE);
            Ok(())
        } else {
            Err(SvsmError::Mem)
        }
    }

    /// Unmaps a 2MB page, returning the previous entry if one was present.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address of the mapping to unmap.
    ///
    /// # Panics
    /// Panics if `vaddr` is not aligned to a 2MB boundary.
    pub fn unmap_2m(&mut self, vaddr: VirtAddr) -> Option<PTEntry> {
        assert!(vaddr.is_aligned(PAGE_SIZE_2M));

        let mapping = self.walk_addr_mut(vaddr);

        match mapping.level {
            1 => Some(mapping.entry.clear()),
            2 | 3 => {
                assert!(!mapping.entry.present());
                None
            }
            _ => unreachable!(),
        }
    }

    /// Maps a 4KB page.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address to map.
    /// - `paddr`: The physical address to map to.
    /// - `flags`: The flags to apply to the mapping.
    /// - `shared`: Indicates whether the mapping is shared.
    ///
    /// # Returns
    /// A result indicating success or failure ([`SvsmError`]).
    pub fn map_4k(
        &mut self,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        let mapping = self.alloc_pte(vaddr, PageSize::Regular);
        let addr = if !shared {
            make_private_address(paddr)
        } else {
            make_shared_address(paddr)
        };

        if mapping.level == 0 {
            mapping.entry.set(addr, flags);
            Ok(())
        } else {
            Err(SvsmError::Mem)
        }
    }

    /// Unmaps a 4KB page, returning the previous entry if one was present.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address of the mapping to unmap.
    pub fn unmap_4k(&mut self, vaddr: VirtAddr) -> Option<PTEntry> {
        let mapping = self.walk_addr_mut(vaddr);

        match mapping.level {
            0 => Some(mapping.entry.clear()),
            _ => {
                assert!(!mapping.entry.present());
                None
            }
        }
    }

    /// Retrieves the physical address of a mapping.
    ///
    /// # Parameters
    /// - `vaddr`: The virtual address to query.
    ///
    /// # Returns
    /// The physical address of the mapping if present; otherwise, an error
    /// ([`SvsmError`]).
    pub fn phys_addr(&self, vaddr: VirtAddr) -> Result<PhysAddr, SvsmError> {
        let mapping = self.walk_addr(vaddr);

        match mapping.level {
            0 => {
                let entry = mapping.entry;
                let offset = vaddr.page_offset();
                if !entry.present() {
                    return Err(SvsmError::Mem);
                }
                Ok(entry.address() + offset)
            }
            1 => {
                let entry = mapping.entry;
                let offset = vaddr.bits() & (PAGE_SIZE_2M - 1);
                if !entry.present() || !entry.huge() {
                    return Err(SvsmError::Mem);
                }

                Ok(entry.address() + offset)
            }
            _ => Err(SvsmError::Mem),
        }
    }

    /// Maps a region of memory using 4KB pages.
    ///
    /// # Parameters
    /// - `vregion`: The virtual memory region to map.
    /// - `phys`: The starting physical address to map to.
    /// - `flags`: The flags to apply to the mapping.
    /// - `shared`: Indicates whether the mapping is shared.
    ///
    /// # Returns
    /// A result indicating success or failure ([`SvsmError`]).
    pub fn map_region_4k(
        &mut self,
        vregion: MemoryRegion<VirtAddr>,
        phys: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        for addr in vregion.iter_pages(PageSize::Regular) {
            let offset = addr - vregion.start();
            self.map_4k(addr, phys + offset, flags, shared)?;
        }
        Ok(())
    }

    /// Unmaps a region of memory using 4KB pages.
    ///
    /// # Parameters
    /// - `vregion`: The virtual memory region to unmap.
    pub fn unmap_region_4k(&mut self, vregion: MemoryRegion<VirtAddr>) {
        for addr in vregion.iter_pages(PageSize::Regular) {
            self.unmap_4k(addr);
        }
    }

    /// Maps a region of memory using 2MB pages.
    ///
    /// # Parameters
    /// - `vregion`: The virtual memory region to map.
    /// - `phys`: The starting physical address to map to.
    /// - `flags`: The flags to apply to the mapping.
    /// - `shared`: Indicates whether the mapping is shared.
    ///
    /// # Returns
    /// A result indicating success or failure ([`SvsmError`]).
    pub fn map_region_2m(
        &mut self,
        vregion: MemoryRegion<VirtAddr>,
        phys: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        for addr in vregion.iter_pages(PageSize::Huge) {
            let offset = addr - vregion.start();
            self.map_2m(addr, phys + offset, flags, shared)?;
        }
        Ok(())
    }

    /// Unmaps a region `vregion` of 2MB pages. The region must be
    /// 2MB-aligned and correspond to a set of huge mappings.
    pub fn unmap_region_2m(&mut self, vregion: MemoryRegion<VirtAddr>) {
        for addr in vregion.iter_pages(PageSize::Huge) {
            self.unmap_2m(addr);
        }
    }

    /// Maps a memory region to physical memory with specified flags.
    ///
    /// # Parameters
    /// - `region`: The virtual memory region to map.
    /// - `phys`: The starting physical address to map to.
    /// - `flags`: The flags to apply to the page table entries.
    ///
    /// # Returns
    /// A result indicating success (`Ok`) or failure (`Err`).
    pub fn map_region(
        &mut self,
        region: MemoryRegion<VirtAddr>,
        phys: PhysAddr,
        flags: PTEntryFlags,
    ) -> Result<(), SvsmError> {
        let mut vaddr = region.start();
        let end = region.end();
        let mut paddr = phys;

        while vaddr < end {
            if vaddr.is_aligned(PAGE_SIZE_2M)
                && paddr.is_aligned(PAGE_SIZE_2M)
                && vaddr + PAGE_SIZE_2M <= end
                && self.map_2m(vaddr, paddr, flags, false).is_ok()
            {
                vaddr = vaddr + PAGE_SIZE_2M;
                paddr = paddr + PAGE_SIZE_2M;
                continue;
            }

            self.map_4k(vaddr, paddr, flags, false)?;
            vaddr = vaddr + PAGE_SIZE;
            paddr = paddr + PAGE_SIZE;
        }

        Ok(())
    }

    /// Unmaps the virtual memory region `vregion`.
    pub fn unmap_region(&mut self, vregion: MemoryRegion<VirtAddr>) {
        let mut vaddr = vregion.start();
        let end = vregion.end();

        while vaddr < end {
            let mapping = self.walk_addr_mut(vaddr);

            match mapping.level {
                0 => {
                    mapping.entry.clear();
                    vaddr = vaddr + PAGE_SIZE;
                }
                1 => {
                    mapping.entry.clear();
                    vaddr = vaddr + PAGE_SIZE_2M;
                }
                _ => {
                    log::error!("Can't unmap - address not mapped {vaddr:#x}");
                    vaddr = vaddr + PAGE_SIZE;
                }
            }
        }
    }
}

impl PageTable {
    /// Populates this page table with the contents of the given subtree
    /// in `part`.
    ///
    /// Returns `true` if the PTE contents were updated.
    pub fn populate_pgtbl_part(&mut self, part: &PageTablePart) -> bool {
        let Some(paddr) = part.address() else {
            return false;
        };
        let idx = part.index();
        let flags = PTEntryFlags::PRESENT
            | PTEntryFlags::WRITABLE
            | PTEntryFlags::USER
            | PTEntryFlags::ACCESSED;
        let entry = &mut self.root[idx];
        let prev = entry.raw();
        entry.set(make_private_address(paddr), flags);
        prev != entry.raw()
    }
}

impl<S: ActiveState> ActivePageTable<S> {
    /// Makes the memory region pages read-only.
    /// This method is meant for global pages only.
    ///
    /// # Safety
    ///
    /// The caller should verify that `region` can be made read-only, i.e. that
    /// no write can happen or that a #PF raised by any tentative write is
    /// expected.
    /// The caller must also ensure that the region start and size are 4k
    /// aligned.
    pub unsafe fn make_region_ro_4k(
        &mut self,
        region: MemoryRegion<VirtAddr>,
    ) -> Result<(), SvsmError> {
        for page in region.iter_pages(PageSize::Regular) {
            let mapping = self.walk_addr_mut(page);
            match mapping.level {
                0 => {
                    let entry = mapping.entry;
                    if !entry.present() || !entry.global() {
                        return Err(SvsmError::Mem);
                    }

                    let flags = PTEntryFlags::data_ro();

                    let paddr = if is_shared(entry.0) {
                        make_shared_address(entry.address())
                    } else {
                        make_private_address(entry.address())
                    };

                    entry.set(paddr, flags);
                }
                1 | 2 => {
                    // Ensure we never fell on a huge page while iterating over the region pages.
                    if mapping.entry.huge() {
                        return Err(SvsmError::Mem);
                    }
                }
                _ => {}
            }
        }

        Ok(())
    }
}

percpu! {
    /// Physical address of this CPU's temporary PML4, used to set up the
    /// temporary self-map (see [`SelfMapGuard`]).
    static TEMP_SELFMAP_PML4: PhysAddr;
}

/// Allocates this CPU's temporary PML4 page, used to set up the temporary self-map
/// (see [`SelfMapGuard`]).
///
/// # Panics
///
/// Panics if the page cannot be allocated, or if this CPU's temporary PML4
/// has already been initialized.
pub(crate) fn init_temp_selfmap() {
    let mut page = PTPage::alloc_box().expect("Failed to allocate temporary self-map PML4");
    let paddr = virt_to_phys(page.vaddr());
    // Set up its recursive self-map entry. The page is used for the lifetime
    // of the CPU.
    page[TempActive::SELFMAP_IDX].set(make_private_address(paddr), PTEntryFlags::task_data());
    PageBox::leak(page);
    TEMP_SELFMAP_PML4
        .init(paddr)
        .expect("Temporary self-map PML4 already initialized");
}

/// How the subtree of a [`SelfMapGuard`] is reachable.
#[derive(Debug)]
enum Backing {
    /// The subtree is populated in the page table currently loaded in CR3, so
    /// it is reachable through the canonical self-map.
    Loaded,
    /// The subtree is reachable through the temporary self-map.
    Temp,
}

/// A PDP-level page table subtree made reachable through a self-map, so that
/// it can be modified without the direct map.
///
/// If the subtree is populated in the page table currently loaded in CR3, the
/// canonical self-map is used. Otherwise, the subtree is temporarily mapped
/// through the temporary self-map, which is torn down when the guard is
/// dropped.
#[derive(Debug)]
pub struct SelfMapGuard<'a> {
    /// Top-level index the subtree is populated at. Mappings must fall within
    /// it, as the subtree only spans this single top-level entry.
    idx: usize,
    /// How the subtree is reachable.
    backing: Backing,
    /// The subtree root is borrowed for the lifetime of the guard, but only
    /// accessed through the self-map.
    _root: PhantomData<&'a mut PTPage>,
}

impl<'a> SelfMapGuard<'a> {
    /// Returns `true` if the subtree at `root_phys` is loaded in the currently
    /// active page table at PML4 index `idx`.
    ///
    /// # Safety
    ///
    /// The currently active page table must have its canonical self-map
    /// installed at [`PGTABLE_LVL3_IDX_PTE_SELFMAP`].
    unsafe fn is_loaded(root_phys: PhysAddr, idx: usize) -> bool {
        let pml4 = ActivePageTable::<Active>::pml4_ptr();
        // SAFETY: the caller guarantees the canonical self-map is active
        let entry = unsafe { (*pml4).entries[idx] };
        entry.present() && entry.address() == root_phys
    }

    /// Makes the PDP subtree rooted at `root`, populated at top-level index
    /// `idx`, reachable through a self-map.
    ///
    /// The canonical self-map is used if the subtree is populated in the page
    /// table currently loaded in CR3, and the temporary self-map otherwise.
    ///
    /// # Safety
    ///
    /// `root` must be the root of a PDP-level page table subtree populated at
    /// `idx`, located at physical address `root_phys`, and the currently
    /// active page table must have its canonical self-map installed at
    /// [`PGTABLE_LVL3_IDX_PTE_SELFMAP`].
    ///
    /// If the subtree is populated in the active page table, the caller must
    /// also ensure that it remains populated at `idx` whenever the returned
    /// guard is used.
    ///
    /// # Panics
    ///
    /// See [`Self::new_temp()`].
    unsafe fn new(root: &'a mut PTPage, root_phys: PhysAddr, idx: usize) -> Self {
        // SAFETY: the caller guarantees the canonical self-map is active
        match unsafe { Self::is_loaded(root_phys, idx) } {
            true => Self {
                idx,
                backing: Backing::Loaded,
                _root: PhantomData,
            },
            // SAFETY: caller upholds safety requirements
            false => unsafe { Self::new_temp(root, root_phys, idx) },
        }
    }

    /// Temporarily maps the PDP subtree rooted at `root`, populated at
    /// top-level index `idx`, through the temporary self-map.
    ///
    /// # Safety
    ///
    /// `root` must be the root of a PDP-level page table subtree
    /// populated at `idx`, located at physical address `root_phys`. The
    /// active page table must have its canonical self-map installed at
    /// [`PGTABLE_LVL3_IDX_PTE_SELFMAP`].
    ///
    /// # Panics
    ///
    /// Panics if the temporary self-map is already in use on this CPU, or if
    /// [`init_temp_selfmap()`] has not been called on this CPU.
    unsafe fn new_temp(_root: &'a mut PTPage, root_phys: PhysAddr, idx: usize) -> Self {
        // Get access to the active PML4 via the real self-map
        // SAFETY: the caller guarantees the canonical self-map is active, so
        // this address points to the active PML4.
        let active_pml4 = unsafe { &mut *ActivePageTable::<Active>::pml4_ptr() };
        assert!(
            !active_pml4[TempActive::SELFMAP_IDX].present(),
            "Attempted nested use of the temporary self-map"
        );

        // Install this CPU's temporary PML4 in the active page table.
        let pml4_phys = TEMP_SELFMAP_PML4.with(|paddr| *paddr);
        active_pml4[TempActive::SELFMAP_IDX]
            .set(make_private_address(pml4_phys), PTEntryFlags::task_data());

        // Point the temporary PML4 at the subtree.
        // SAFETY: the temporary PML4 was just installed, so it is reachable
        // through its own recursive self-map entry at this address.
        let temp_pml4 = unsafe { &mut *ActivePageTable::<TempActive>::pml4_ptr() };
        temp_pml4[idx].set(make_private_address(root_phys), PTEntryFlags::task_data());

        Self {
            idx,
            backing: Backing::Temp,
            // Keep the lifetime of the root page borrow. The page itself
            // is accessed through the selfmap.
            _root: PhantomData,
        }
    }

    /// View the subtree as an [`ActivePageTable`] reachable through the
    /// self-map `S`. The caller must pick `S` according to `self.backing`.
    // The `&mut self` borrow is required for soundness even though the body
    // does not write through `self`: the returned view aliases the subtree
    // root, so exclusive access must be held. clippy cannot see this alias.
    #[allow(clippy::needless_pass_by_ref_mut)]
    fn view<S: ActiveState>(&mut self) -> &mut ActivePageTable<S> {
        // `PTPage` and `ActivePageTable` must have identical layouts.
        const {
            assert!(size_of::<ActivePageTable<S>>() == size_of::<PTPage>());
            assert!(align_of::<ActivePageTable<S>>() == align_of::<PTPage>());
        };
        let root = ActivePageTable::<S>::pdp_ptr(self.idx).cast::<ActivePageTable<S>>();
        // SAFETY: the subtree root is reachable through the self-map `S`, as
        // established at construction, and the guard holds an exclusive borrow
        // of it. `ActivePageTable` is a `repr(transparent)` wrapper over a
        // `PTPage`, so the cast is valid.
        unsafe { &mut *root }
    }

    /// Maps a 4KB page in the subtree. See [`ActivePageTable::map_4k`].
    pub fn map_4k(
        &mut self,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        assert_eq!(PageTable::index::<3>(vaddr), self.idx);
        match self.backing {
            Backing::Loaded => self.view::<Loaded>().map_4k(vaddr, paddr, flags, shared),
            Backing::Temp => self
                .view::<TempActive>()
                .map_4k(vaddr, paddr, flags, shared),
        }
    }

    /// Maps a 2MB page in the subtree. See [`ActivePageTable::map_2m`].
    pub fn map_2m(
        &mut self,
        vaddr: VirtAddr,
        paddr: PhysAddr,
        flags: PTEntryFlags,
        shared: bool,
    ) -> Result<(), SvsmError> {
        assert_eq!(PageTable::index::<3>(vaddr), self.idx);
        match self.backing {
            Backing::Loaded => self.view::<Loaded>().map_2m(vaddr, paddr, flags, shared),
            Backing::Temp => self
                .view::<TempActive>()
                .map_2m(vaddr, paddr, flags, shared),
        }
    }

    /// Unmaps a 4KB page in the subtree. See [`ActivePageTable::unmap_4k`].
    pub fn unmap_4k(&mut self, vaddr: VirtAddr) -> Option<PTEntry> {
        assert_eq!(PageTable::index::<3>(vaddr), self.idx);
        match self.backing {
            Backing::Loaded => self.view::<Loaded>().unmap_4k(vaddr),
            Backing::Temp => self.view::<TempActive>().unmap_4k(vaddr),
        }
    }

    /// Unmaps a 2MB page in the subtree. See [`ActivePageTable::unmap_2m`].
    pub fn unmap_2m(&mut self, vaddr: VirtAddr) -> Option<PTEntry> {
        assert_eq!(PageTable::index::<3>(vaddr), self.idx);
        match self.backing {
            Backing::Loaded => self.view::<Loaded>().unmap_2m(vaddr),
            Backing::Temp => self.view::<TempActive>().unmap_2m(vaddr),
        }
    }
}

impl Drop for SelfMapGuard<'_> {
    fn drop(&mut self) {
        if !matches!(self.backing, Backing::Temp) {
            return;
        }

        // Detach the subtree while the temporary PML4 is still reachable.
        // SAFETY: the temporary PML4 is installed (done at construction),
        // so it is reachable through the temporary self-map.
        let temp_pml4 = unsafe { &mut *ActivePageTable::<TempActive>::pml4_ptr() };
        temp_pml4[self.idx].clear();

        // SAFETY: the canonical self-map is active (checked at
        // construction), so this address points to the active PML4.
        let active_pml4 = unsafe { &mut *ActivePageTable::<Active>::pml4_ptr() };
        active_pml4[TempActive::SELFMAP_IDX].clear();
        flush_tlb_global_percpu();
    }
}

impl ActivePageTable<TempActive> {
    /// Frees all level-0 page table pages referenced by a level-1 page.
    fn free_lvl1(page: &PTPage) {
        for entry in page.entries.iter() {
            if entry.present() && !entry.huge() {
                free_page_phys(entry.address());
            }
        }
    }

    /// Frees all level-1 and level-0 page table pages of this level-2 subtree,
    /// which is populated at top-level index `idx`.
    fn free_lvl2(&self, idx: usize) {
        // A level-1 page under this subtree's PDPT entry `i` is reachable
        // through the temporary self-map at `[S, S, idx, i, 0]`, where `S` is
        // the temporary self-map index.
        let s = TempActive::SELFMAP_IDX;
        let base = virt_from_idx(s) + (s << PAGE_SHIFT_1G) + (idx << PAGE_SHIFT_2M);

        for (i, entry) in self.inner.entries.iter().enumerate() {
            if entry.present() && !entry.huge() {
                let l1_vaddr = base + (i << PAGE_SHIFT);
                // SAFETY: the level-1 page is reachable through the temporary
                // self-map at the computed address.
                let l1_page = unsafe { &*l1_vaddr.as_ptr() };
                Self::free_lvl1(l1_page);
                free_page_phys(entry.address());
            }
        }
    }
}

/// Represents a sub-tree of a page-table which can be mapped at a top-level index
#[derive(Debug, FromZeros)]
struct RawPageTablePart {
    page: PTPage,
}

/// Sub-tree of a page table that can be populated at the top-level
/// used for virtual memory management
#[derive(Debug)]
pub struct PageTablePart {
    /// The root of the page-table sub-tree, along with its physical address
    raw: Option<(PageBox<RawPageTablePart>, PhysAddr)>,
    /// The top-level index this PageTablePart is populated at
    idx: usize,
}

impl PageTablePart {
    /// Create a new PageTablePart and allocate a root page for the page-table sub-tree.
    ///
    /// # Arguments
    ///
    /// - `start`: Virtual start address this PageTablePart maps
    ///
    /// # Returns
    ///
    /// A new instance of PageTablePart
    pub fn new(start: VirtAddr) -> Self {
        PageTablePart {
            raw: None,
            idx: PageTable::index::<3>(start),
        }
    }

    pub fn alloc(&mut self) {
        self.get_or_init_mut();
    }

    fn get_or_init_mut(&mut self) -> (&mut RawPageTablePart, PhysAddr) {
        let (root, paddr) = self.raw.get_or_insert_with(|| {
            let root = PageBox::<RawPageTablePart>::try_new_zeroed()
                .expect("Failed to allocate page table page");
            let paddr = virt_to_phys(root.vaddr());
            (root, paddr)
        });
        (root, *paddr)
    }

    fn get_mut(&mut self) -> Option<(&mut RawPageTablePart, PhysAddr)> {
        let (root, paddr) = self.raw.as_mut()?;
        Some((root, *paddr))
    }

    /// Request PageTable index to populate this instance to
    ///
    /// # Returns
    ///
    /// Index of the top-level PageTable this sub-tree is populated to
    pub fn index(&self) -> usize {
        self.idx
    }

    /// Request physical base address of the page-table sub-tree. This is
    /// needed to populate the PageTablePart.
    ///
    /// # Returns
    ///
    /// Physical base address of the page-table sub-tree
    pub fn address(&self) -> Option<PhysAddr> {
        self.raw.as_ref().map(|(_, paddr)| *paddr)
    }

    /// Makes this subtree reachable through a self-map so it can be modified
    /// as an [`ActivePageTable`], allocating its root if needed.
    pub fn as_active(&mut self) -> SelfMapGuard<'_> {
        let idx = self.idx;
        let (root, paddr) = self.get_or_init_mut();
        // SAFETY: a `PageTablePart` always holds a level-2 subtree populated
        // at `idx`, located at `paddr`. If it is populated in the active page
        // table, it remains so while the guard is used, as described in
        // `SelfMapGuard::new()`.
        unsafe { SelfMapGuard::new(&mut root.page, paddr, idx) }
    }

    /// Like [`Self::as_active`], but returns `None` if the subtree has not been
    /// allocated yet.
    pub fn try_as_active(&mut self) -> Option<SelfMapGuard<'_>> {
        let idx = self.idx;
        let (root, paddr) = self.get_mut()?;
        // SAFETY: as in [`Self::as_active`].
        Some(unsafe { SelfMapGuard::new(&mut root.page, paddr, idx) })
    }
}

impl Drop for PageTablePart {
    fn drop(&mut self) {
        let idx = self.idx;
        let Some((root, paddr)) = self.get_mut() else {
            return;
        };

        // The active page table should not reference freed pages
        assert!(
            // SAFETY: the canonical self-map is always active.
            unsafe { !SelfMapGuard::is_loaded(paddr, idx) },
            "PageTablePart freed while still reachable through active page table"
        );

        // Free the intermediate page table pages through the temporary
        // self-map, whose teardown flushes any TLB entries referencing them.
        // SAFETY: a `PageTablePart` always holds a level-2 subtree populated
        // at `idx`, located at `paddr`.
        let mut subtree = unsafe { SelfMapGuard::new_temp(&mut root.page, paddr, idx) };
        subtree.view::<TempActive>().free_lvl2(idx);
    }
}

bitflags! {
    /// Flags to represent how memory is accessed, e.g. write data to the
    /// memory or fetch code from the memory.
    #[derive(Clone, Copy, Debug)]
    pub struct MemAccessMode: u32 {
        const WRITE     = 1 << 0;
        const FETCH     = 1 << 1;
    }
}

/// Attributes to determin Whether a memory access (write/fetch) is permitted
/// by a translation which includes the paging-mode modifiers in CR0, CR4 and
/// EFER; EFLAGS.AC; and the supervisor/user mode access.
#[derive(Clone, Copy, Debug)]
pub struct PTWalkAttr {
    cr0: CR0Flags,
    cr4: CR4Flags,
    efer: EFERFlags,
    flags: RFlags,
    user_mode_access: bool,
    pm: PagingMode,
}

impl PTWalkAttr {
    /// Creates a new `PTWalkAttr` instance with the specified attributes.
    ///
    /// # Arguments
    ///
    /// * `cr0`, `cr4`, and `efer` - Represent the control register
    ///   flags for CR0, CR4, and EFER respectively.
    /// * `flags` - Represents the CPU Flags.
    /// * `user_mode_access` - Indicates whether the access is in user mode.
    ///
    /// Returns a new `PTWalkAttr` instance.
    pub fn new(
        cr0: CR0Flags,
        cr4: CR4Flags,
        efer: EFERFlags,
        flags: RFlags,
        user_mode_access: bool,
    ) -> Self {
        Self {
            cr0,
            cr4,
            efer,
            flags,
            user_mode_access,
            pm: PagingMode::new(efer, cr0, cr4),
        }
    }

    /// Checks the access rights for a page table entry.
    ///
    /// # Arguments
    ///
    /// * `entry` - The page table entry to check.
    /// * `mem_am` - Indicates how to access the memory.
    /// * `last_level` - Indicates whether the entry is at the last level
    ///   of the page table.
    /// * `pteflags` - The PTE flags to indicate if the corresponding page
    ///   table entry allows the access rights.
    ///
    /// # Returns
    ///
    /// Returns `Ok((entry, leaf))` if the access rights are valid, where
    /// `entry` is the modified page table entry and `leaf` is a boolean
    /// indicating whether the entry is a leaf node, or `Err(PageFaultError)`
    /// to indicate the page fault error code if the access rights are invalid.
    pub fn check_access_rights(
        &self,
        entry: PTEntry,
        mem_am: MemAccessMode,
        level: usize,
        pteflags: &mut PTEntryFlags,
    ) -> Result<(PTEntry, bool), PageFaultError> {
        let pf_err = self.default_pf_err(mem_am) | PageFaultError::P;

        if !entry.present() {
            // Entry is not present.
            return Err(pf_err & !PageFaultError::P);
        }

        if entry.has_reserved_bits(self.pm, level) {
            // Reserved bits have been set.
            return Err(pf_err | PageFaultError::R);
        }

        // SDM 4.6.1 Determination of Access Rights:
        // If the U/S flag (bit 2) is 0 in at least one of the
        // paging-structure entries, the address is a supervisor-mode
        // address. Otherwise, the address is a user-mode address.
        // So by-default assume the address is user mode address.
        if !entry.user() {
            *pteflags &= !PTEntryFlags::USER;
        }

        // SDM 4.6.1 Determination of Access Rights:
        // R/W flag (bit 1) is 1 in every paging-structure entry controlling
        // the translation and with a protection key for which write access is
        // permitted; data may not be written to any supervisor-mode
        // address with a translation for which the R/W flag is 0 in any
        // paging-structure entry controlling the translation.
        // The same for user mode address
        if !entry.writable() {
            *pteflags &= !PTEntryFlags::WRITABLE;
        }

        // SDM 4.6.1 Determination of Access Rights:
        // For non 32-bit paging modes with IA32_EFER.NXE = 1, instructions
        // may be fetched from any supervisormode address with a translation
        // for which the XD flag (bit 63) is 0 in every paging-structure entry
        // controlling the translation; instructions may not be fetched from
        // any supervisor-mode address with a translation for which the XD flag
        // is 1 in any paging-structure entry controlling the translation
        if self.efer.contains(EFERFlags::NXE) && entry.nx() {
            *pteflags |= PTEntryFlags::NX;
        } else if !self.efer.contains(EFERFlags::NXE) && entry.nx() {
            // XD bit must be 0 if efer.NXE = 0
            return Err(pf_err | PageFaultError::R);
        }

        let leaf = if level == 0 || entry.huge() {
            // User mode cannot access any supervisor mode addresses
            if self.user_mode_access && !pteflags.contains(PTEntryFlags::USER) {
                return Err(pf_err);
            }

            // Always check for reading. For the case of supervisor mode read user
            // mode addresses, do special checking. For other cases, read is allowed.
            if !self.user_mode_access && pteflags.contains(PTEntryFlags::USER) {
                // Read not allowed with SMAP = 1 && flags.ac = 0
                if self.cr4.contains(CR4Flags::SMAP) && !self.flags.contains(RFlags::AC) {
                    return Err(pf_err);
                }
            }

            if mem_am.contains(MemAccessMode::WRITE) {
                if !self.user_mode_access && pteflags.contains(PTEntryFlags::USER) {
                    // Check supervisor mode write user mode addresses
                    if !self.cr0.contains(CR0Flags::WP) {
                        // Check write with CR0.WP = 0
                        if self.cr4.contains(CR4Flags::SMAP) && !self.flags.contains(RFlags::AC) {
                            // Write not allowed with SMAP = 1 && flags.ac = 0
                            return Err(pf_err);
                        }
                    } else {
                        // Check write with CR0.WP = 1
                        if !self.cr4.contains(CR4Flags::SMAP) {
                            // SMAP = 0
                            if !pteflags.contains(PTEntryFlags::WRITABLE) {
                                // Write not allowed R/W = 0
                                return Err(pf_err);
                            }
                        } else {
                            // SMAP = 1
                            if !self.flags.contains(RFlags::AC)
                                || !pteflags.contains(PTEntryFlags::WRITABLE)
                            {
                                // Write not allowed with flags.AC = 0 || R/W = 0
                                return Err(pf_err);
                            }
                        }
                    }
                } else if !self.user_mode_access && !pteflags.contains(PTEntryFlags::USER) {
                    // Check supervisor mode write supervisor mode addresses
                    if self.cr0.contains(CR0Flags::WP) && !pteflags.contains(PTEntryFlags::WRITABLE)
                    {
                        // Write not allowed with CR0.WP = 1 && R/W = 0
                        return Err(pf_err);
                    }
                } else if self.user_mode_access && pteflags.contains(PTEntryFlags::USER) {
                    // Check user mode write user mode addresses
                    if !pteflags.contains(PTEntryFlags::WRITABLE) {
                        // Write not allowed R/W = 0
                        return Err(pf_err);
                    }
                }
                // User mode write supervisor mode addresses is checked already
            }

            if mem_am.contains(MemAccessMode::FETCH) {
                // For instruction fetch, the rule is the same except for the case of
                // supervisor mode fetch user mode addresses
                if !self.user_mode_access && pteflags.contains(PTEntryFlags::USER) {
                    // Fetch not allowed with SMEP = 1
                    if self.cr4.contains(CR4Flags::SMEP) {
                        return Err(pf_err);
                    }
                }

                // For non-32bit paging mode, fetch not allowed with efer.NXE = 1 && XD = 1
                if self.cr4.contains(CR4Flags::PAE)
                    && self.efer.contains(EFERFlags::NXE)
                    && pteflags.contains(PTEntryFlags::NX)
                {
                    return Err(pf_err);
                }
            }
            true
        } else {
            false
        };

        Ok((entry, leaf))
    }

    fn default_pf_err(&self, mem_am: MemAccessMode) -> PageFaultError {
        let mut err = PageFaultError::empty();

        if mem_am.contains(MemAccessMode::WRITE) {
            err |= PageFaultError::W;
        }

        if mem_am.contains(MemAccessMode::FETCH) {
            err |= PageFaultError::I;
        }

        if self.user_mode_access {
            err |= PageFaultError::U;
        }

        err
    }
}
