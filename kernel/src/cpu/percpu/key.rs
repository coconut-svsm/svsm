// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2026 Advanced Micro Devices, Inc.
//
// Author: Joerg Roedel <joerg.roedel@amd.com>

//! Linker-backed per-CPU variables.

#[cfg(target_os = "none")]
use core::arch::asm;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::{MaybeUninit, offset_of};
#[cfg(target_os = "none")]
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::address::VirtAddr;
use crate::cpu::cpuset::MAX_CPUS;
#[cfg(target_os = "none")]
use crate::cpu::msr::{MSR_GS_BASE, read_msr, write_msr};
use crate::error::SvsmError;
#[cfg(target_os = "none")]
use crate::mm::TryPtr;
#[cfg(target_os = "none")]
use crate::mm::vm::{Mapping, VMFileMappingFlags, VMR, VMalloc};
use crate::mm::{
    SIZE_1K, SIZE_1M, STACK_TOTAL_SIZE, SVSM_PERCPU_BASE, SVSM_PERCPU_TEMP_BASE_2M,
    SVSM_XSAVE_AREA_BASE,
};
use crate::types::PAGE_SIZE;

const PERCPU_SECTION_BASE: VirtAddr = SVSM_PERCPU_BASE.const_add(64 * SIZE_1M);
const PERCPU_SECTION_STRIDE: usize = 64 * SIZE_1K;
// Keep this limit in sync with svsm.lds.
const PERCPU_TEMPLATE_LIMIT: usize = 32 * SIZE_1K;

// The VMSA and CAA sit at the top of each slot, with an unmapped page
// above, between, and below the mappings.
const PERCPU_VMSA_OFFSET: usize = PERCPU_SECTION_STRIDE - 2 * PAGE_SIZE;
const PERCPU_CAA_OFFSET: usize = PERCPU_SECTION_STRIDE - 4 * PAGE_SIZE;

const _: () = {
    assert!(PERCPU_SECTION_BASE.as_usize() % PERCPU_SECTION_STRIDE == 0);
    assert!(PERCPU_TEMPLATE_LIMIT % PAGE_SIZE == 0);
    assert!(PERCPU_TEMPLATE_LIMIT + PAGE_SIZE <= PERCPU_CAA_OFFSET);
    assert!(
        SVSM_XSAVE_AREA_BASE.const_add(STACK_TOTAL_SIZE).as_usize()
            <= PERCPU_SECTION_BASE.as_usize()
    );
    assert!(
        PERCPU_SECTION_BASE
            .const_add(MAX_CPUS * PERCPU_SECTION_STRIDE)
            .as_usize()
            <= SVSM_PERCPU_TEMP_BASE_2M.as_usize()
    );
};

#[cfg(target_os = "none")]
unsafe extern "C" {
    static percpu_start: u8;
    static percpu_end: u8;
}

fn percpu_section_base(cpu_index: usize) -> VirtAddr {
    assert!(cpu_index < MAX_CPUS);
    PERCPU_SECTION_BASE + cpu_index * PERCPU_SECTION_STRIDE
}

pub(super) fn percpu_vmsa_base(cpu_index: usize) -> VirtAddr {
    percpu_section_base(cpu_index) + PERCPU_VMSA_OFFSET
}

pub(super) fn percpu_caa_base(cpu_index: usize) -> VirtAddr {
    percpu_section_base(cpu_index) + PERCPU_CAA_OFFSET
}

#[cfg(target_os = "none")]
fn percpu_section_size() -> usize {
    let size = ptr::addr_of!(percpu_end) as usize - ptr::addr_of!(percpu_start) as usize;
    assert!(size > 0 && size <= PERCPU_TEMPLATE_LIMIT);
    size
}

/// Return the relocation delta installed in GS.base on the target CPU.
#[cfg(target_os = "none")]
pub(in crate::cpu) fn percpu_gs_base(cpu_index: usize) -> usize {
    percpu_section_base(cpu_index)
        .as_usize()
        .wrapping_sub(ptr::addr_of!(percpu_start) as usize)
}

#[cfg(not(target_os = "none"))]
pub(in crate::cpu) fn percpu_gs_base(_cpu_index: usize) -> usize {
    0
}

/// Header at the beginning of every per-CPU data area.
#[cfg(target_os = "none")]
#[allow(dead_code)]
#[repr(C)]
struct PerCpuHeader {
    /// Relocation delta of this per-CPU area, as installed in `%GS.base`.
    /// Zero in the linker template.
    gs_base: usize,
    ready: AtomicBool,
}

#[cfg(target_os = "none")]
#[allow(dead_code)]
#[used]
#[unsafe(link_section = ".percpu.header")]
static PERCPU_HEADER: PerCpuHeader = PerCpuHeader {
    gs_base: 0,
    ready: AtomicBool::new(false),
};

/// Return the current CPU index once its local keys and stack bounds are ready.
#[cfg(target_os = "none")]
pub fn try_current_cpu_index() -> Option<usize> {
    let gs = read_msr(MSR_GS_BASE) as usize;
    let offset = gs.checked_sub(percpu_gs_base(0))?;
    let cpu_index = offset / PERCPU_SECTION_STRIDE;
    if cpu_index >= MAX_CPUS || offset % PERCPU_SECTION_STRIDE != 0 {
        return None;
    }

    let addr = percpu_section_base(cpu_index) + offset_of!(PerCpuHeader, ready);
    // SAFETY: A mapped address belongs to the readiness byte of this CPU's
    // section. The probe also works before the normal IDT is installed.
    let ready = unsafe { TryPtr::<u8>::new(addr).read_early() }.ok()?;
    (ready == 1).then_some(cpu_index)
}

#[cfg(not(target_os = "none"))]
pub fn try_current_cpu_index() -> Option<usize> {
    None
}

#[cfg(target_os = "none")]
pub(crate) fn mark_percpu_ready(cpu_index: usize) {
    let base = percpu_section_base(cpu_index);
    // SAFETY: The current CPU initialized its own mapped header during setup
    // and the mapping remains live for the lifetime of the CPU.
    unsafe { &*base.as_ptr::<PerCpuHeader>() }
        .ready
        .store(true, Ordering::Release);
}

#[cfg(not(target_os = "none"))]
pub(crate) fn mark_percpu_ready(_cpu_index: usize) {}

/// An allocated copy of the linker-defined per-CPU data section.
#[derive(Debug)]
pub(super) struct PerCpuArea {
    #[cfg(target_os = "none")]
    mapping: Mapping,
    initialized: AtomicBool,
}

impl PerCpuArea {
    /// Allocate and initialize a new per-CPU data area.
    #[cfg(target_os = "none")]
    pub(super) fn new() -> Result<Self, SvsmError> {
        let size = percpu_section_size();
        let mapping =
            VMalloc::new_mapping(size, VMFileMappingFlags::Read | VMFileMappingFlags::Write)?;
        Ok(Self {
            mapping,
            initialized: AtomicBool::new(false),
        })
    }

    /// Construct an inert per-CPU area for host-side unit tests.
    #[cfg(not(target_os = "none"))]
    pub(super) fn new() -> Result<Self, SvsmError> {
        Ok(Self {
            initialized: AtomicBool::new(false),
        })
    }

    /// Insert this area's backing storage into its per-CPU virtual range.
    #[cfg(target_os = "none")]
    pub(super) fn map(&self, vm_range: &VMR, cpu_index: usize) -> Result<(), SvsmError> {
        vm_range.insert_at(percpu_section_base(cpu_index), self.mapping.clone())?;
        Ok(())
    }

    /// Host-side tests do not allocate a separate per-CPU mapping.
    #[cfg(not(target_os = "none"))]
    pub(super) fn map(
        &self,
        _vm_range: &crate::mm::vm::VMR,
        _cpu_index: usize,
    ) -> Result<(), SvsmError> {
        Ok(())
    }

    /// Copy the linker template into the mapped area on its target CPU.
    #[cfg(target_os = "none")]
    pub(super) fn initialize(&self, cpu_index: usize) -> bool {
        if self.initialized.swap(true, Ordering::Acquire) {
            return false;
        }

        let start = ptr::addr_of!(percpu_start);
        let size = percpu_section_size();
        let base = percpu_section_base(cpu_index).as_mut_ptr::<u8>();

        // SAFETY: `map()` established a writable mapping of at least `size`
        // bytes in the active target CPU's page table. The linker symbols
        // bound the initialized template, which does not overlap that mapping.
        // The header is the first object in the template, so it is valid and
        // properly aligned at `base` and can be updated before the area is used.
        unsafe {
            ptr::copy_nonoverlapping(start, base, size);
            base.cast::<PerCpuHeader>().write(PerCpuHeader {
                gs_base: percpu_gs_base(cpu_index),
                ready: AtomicBool::new(false),
            });
        }

        true
    }

    /// Host-side tests use the linker template directly.
    #[cfg(not(target_os = "none"))]
    pub(super) fn initialize(&self, _cpu_index: usize) -> bool {
        !self.initialized.swap(true, Ordering::Acquire)
    }

    /// Make this the active per-CPU data area on the current CPU.
    #[cfg(target_os = "none")]
    pub(super) fn load(cpu_index: usize) {
        // SAFETY: The relocation delta makes a GS-relative reference to a
        // symbol in the linker template resolve to the corresponding address
        // in this CPU's mapped copy. The area remains allocated for the CPU's
        // lifetime.
        unsafe {
            write_msr(MSR_GS_BASE, percpu_gs_base(cpu_index) as u64);
        }
    }

    /// Host tests use the linker template directly and need no `%GS` setup.
    #[cfg(not(target_os = "none"))]
    pub(super) fn load(_cpu_index: usize) {}
}

/// Storage backing a [`PerCpuKey`].
///
/// This type is public only so that it can be referenced by the exported
/// [`percpu!`](crate::percpu) macro.
#[doc(hidden)]
#[derive(Debug)]
#[repr(C)]
pub struct PerCpuStorage<T> {
    // Keep the value first so an assembly-visible backing symbol addresses
    // the value itself rather than the initialization state.
    value: UnsafeCell<MaybeUninit<T>>,
    state: AtomicU8,
}

const PERCPU_UNINITIALIZED: u8 = 0;
const PERCPU_INITIALIZING: u8 = 1;
const PERCPU_INITIALIZED: u8 = 2;

// SAFETY: Each copy of the storage is accessed only by its owning CPU. Shared
// references may be reentrant on that CPU, so the contained type must be Sync.
unsafe impl<T: Sync> Sync for PerCpuStorage<T> {}

impl<T> PerCpuStorage<T> {
    // Assembly code relies on PerCpuStorage.value to be at offset 0
    const _VALUE_AT_OFFSET_0: () = assert!(offset_of!(PerCpuStorage<T>, value) == 0);

    /// Construct initialized storage for use by [`percpu!`](crate::percpu).
    #[doc(hidden)]
    pub const fn new(value: T) -> Self {
        Self {
            value: UnsafeCell::new(MaybeUninit::new(value)),
            state: AtomicU8::new(PERCPU_INITIALIZED),
        }
    }

    /// Construct uninitialized storage for use by [`percpu!`](crate::percpu).
    ///
    /// The value's backing bytes are zero-filled so assembly can treat an
    /// exported symbol as zero before initialization. They must not be
    /// interpreted as a `T` until initialization completes.
    #[doc(hidden)]
    pub const fn uninit() -> Self {
        Self {
            // Keep the backing bytes zeroed before initialization. Assembly
            // users of an exported per-CPU symbol can then use a zero value as
            // the not-yet-installed sentinel without constructing a `T`.
            value: UnsafeCell::new(MaybeUninit::zeroed()),
            state: AtomicU8::new(PERCPU_UNINITIALIZED),
        }
    }
}

/// A key providing access to one instance of a per-CPU variable.
///
/// Keys are declared with the [`percpu!`](crate::percpu) macro. Values are
/// accessed through [`with`](Self::with), which prevents a CPU-local reference
/// from escaping the closure.
///
/// A `PerCpuKey` has semantics similar to
/// [`ImmutAfterInitCell`](crate::utils::immut_after_init::ImmutAfterInitCell)
/// and differs in two ways:
///
/// - `ImmutAfterInitCell` must be thread-safe, thus requires its types to be
///   `Send + Sync`. A `PerCpuKey` does not need these constraints on its type.
/// - `PerCpuKey` must support static compile-time initialization and does not
///   need a `Drop` implementation.
#[derive(Debug)]
pub struct PerCpuKey<T: 'static> {
    template: &'static PerCpuStorage<T>,
    _marker: PhantomData<T>,
}

impl<T: 'static> PerCpuKey<T> {
    /// Construct a key for use by [`percpu!`](crate::percpu).
    ///
    /// # Safety
    ///
    /// `template` must be placed in the `.percpu` linker section, so that its
    /// offset within the section identifies the same storage in every
    /// per-CPU area.
    #[doc(hidden)]
    pub const unsafe fn new(template: &'static PerCpuStorage<T>) -> Self {
        Self {
            template,
            _marker: PhantomData,
        }
    }

    /// Return the address of this key's storage in the per-CPU area with the
    /// given relocation delta.
    #[cfg(target_os = "none")]
    fn storage_ptr(&'static self, gs_base: usize) -> *const PerCpuStorage<T> {
        (ptr::from_ref(self.template) as usize).wrapping_add(gs_base) as *const PerCpuStorage<T>
    }

    /// Return the address of this key's value in a specific per-CPU area.
    #[cfg(target_os = "none")]
    pub(crate) fn ptr_for(&'static self, cpu_index: usize) -> *const T {
        self.storage_ptr(percpu_gs_base(cpu_index)).cast::<T>()
    }

    /// Return the address of this key's value in the host-side template.
    #[cfg(not(target_os = "none"))]
    pub(crate) fn ptr_for(&'static self, _cpu_index: usize) -> *const T {
        self.template.value.get().cast::<T>()
    }

    #[cfg(target_os = "none")]
    fn storage(&'static self) -> &'static PerCpuStorage<T> {
        let gs_base: usize;
        // SAFETY: CPU setup installs a GS relocation delta for a valid copy of
        // the linker-defined per-CPU section. The GS-relative header reference
        // therefore resolves to the copy, whose first word contains the
        // relocation delta of the per-CPU area and is initialized before any
        // key access.
        unsafe {
            asm!(
                "movq %gs:{header}(%rip), {gs_base}",
                header = sym PERCPU_HEADER,
                gs_base = out(reg) gs_base,
                options(att_syntax, nostack, readonly),
            );
        }

        // A zero delta would resolve to the linker template itself.
        assert!(gs_base != 0, "per-CPU area is not set up on this CPU");
        let storage = self.storage_ptr(gs_base);

        // SAFETY: The relocation delta identifies this key's storage in a live
        // per-CPU section copy, and the returned reference is shared only on
        // this CPU.
        unsafe { &*storage }
    }

    #[cfg(not(target_os = "none"))]
    fn storage(&'static self) -> &'static PerCpuStorage<T> {
        self.template
    }
}

impl<T: Sync + 'static> PerCpuKey<T> {
    /// Return whether this CPU's value has been initialized.
    ///
    /// # Panics
    ///
    /// On the SVSM target, this function may only be called after per-CPU
    /// setup has installed the current CPU's `%GS` base.
    pub fn is_initialized(&'static self) -> bool {
        self.storage().state.load(Ordering::Acquire) == PERCPU_INITIALIZED
    }

    /// Initialize this CPU's value.
    ///
    /// # Returns
    ///
    /// `Ok(())` when the value was installed. If the value is already
    /// initialized or initialization is in progress, returns `Err(value)`.
    ///
    /// # Panics
    ///
    /// On the SVSM target, this function may only be called after per-CPU
    /// setup has installed the current CPU's `%GS` base.
    pub fn init(&'static self, value: T) -> Result<(), SvsmError> {
        let storage = self.storage();
        if storage
            .state
            .compare_exchange(
                PERCPU_UNINITIALIZED,
                PERCPU_INITIALIZING,
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(SvsmError::Mem);
        }

        // SAFETY: The state transition above gives this invocation exclusive
        // initialization access. Readers require the initialized state and
        // cannot observe the value until the Release store below.
        unsafe {
            (*storage.value.get()).write(value);
        }
        storage.state.store(PERCPU_INITIALIZED, Ordering::Release);
        Ok(())
    }

    /// Borrow this CPU's value for the duration of `f`, if initialized.
    ///
    /// # Panics
    ///
    /// On the SVSM target, this function may only be called after per-CPU
    /// setup has installed the current CPU's `%GS` base.
    pub fn try_with<F, R>(&'static self, f: F) -> Option<R>
    where
        F: FnOnce(&T) -> R,
    {
        let storage = self.storage();
        if storage.state.load(Ordering::Acquire) != PERCPU_INITIALIZED {
            return None;
        }

        // SAFETY: PerCpuStorage requires T: Sync and only shared references are
        // handed to callers. The Acquire load above observed the initialized
        // state, so the MaybeUninit contains a fully initialized value.
        Some(f(unsafe { (*storage.value.get()).assume_init_ref() }))
    }

    /// Borrow this CPU's value for the duration of `f`.
    ///
    /// # Panics
    ///
    /// Panics if this CPU's value is uninitialized or is currently being
    /// initialized. On the SVSM target, this function may only be called after
    /// per-CPU setup has installed the current CPU's `%GS` base.
    pub fn with<F, R>(&'static self, f: F) -> R
    where
        F: FnOnce(&T) -> R,
    {
        self.try_with(f)
            .expect("per-CPU variable is not initialized")
    }
}

/// Declare one or more linker-backed per-CPU variables.
///
/// Each declaration creates a [`PerCpuKey`] and places its backing value in
/// the `.percpu` data section. Per-CPU values live for the kernel lifetime and
/// are never dropped. Declarations without an initializer must be initialized
/// on each CPU with [`PerCpuKey::init`] before they are accessed.
///
/// Initialized declarations are copied byte-for-byte from the linker template.
/// Initializers must therefore have a representation which can safely seed
/// independent instances. Values requiring CPU-specific runtime construction
/// should use the uninitialized declaration form.
///
/// A declaration that needs to be accessed from assembly can use
/// `#[percpu_asm_symbol("symbol_name")]`. The named symbol addresses the stored
/// value and can be referenced directly with `%gs:symbol_name(%rip)`.
/// Before runtime initialization, an assembly-visible value is zero-filled but
/// is not a valid `T`; assembly may only use the zero value as an uninitialized
/// sentinel.
///
/// # Examples
///
/// ```
/// use core::sync::atomic::{AtomicUsize, Ordering};
/// use svsm::percpu;
///
/// percpu! {
///     static COUNTER: AtomicUsize = AtomicUsize::new(0);
/// }
///
/// COUNTER.with(|counter| counter.fetch_add(1, Ordering::Relaxed));
/// ```
#[macro_export]
macro_rules! percpu {
    () => {};
    (
        #[percpu_asm_symbol($symbol:literal)]
        $(#[$attr:meta])*
        $vis:vis static $name:ident: $ty:ty;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        $vis static $name: $crate::cpu::percpu::PerCpuKey<$ty> = {
            #[used]
            #[unsafe(export_name = $symbol)]
            #[unsafe(link_section = ".percpu")]
            static VALUE: $crate::cpu::percpu::PerCpuStorage<$ty> =
                $crate::cpu::percpu::PerCpuStorage::uninit();
            // SAFETY: `VALUE` is placed in the `.percpu` section.
            unsafe { $crate::cpu::percpu::PerCpuKey::new(&VALUE) }
        };

        $crate::percpu! { $($rest)* }
    };
    (
        #[percpu_asm_symbol($symbol:literal)]
        $(#[$attr:meta])*
        $vis:vis static $name:ident: $ty:ty = $value:expr;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        $vis static $name: $crate::cpu::percpu::PerCpuKey<$ty> = {
            #[used]
            #[unsafe(export_name = $symbol)]
            #[unsafe(link_section = ".percpu")]
            static VALUE: $crate::cpu::percpu::PerCpuStorage<$ty> =
                $crate::cpu::percpu::PerCpuStorage::new($value);
            // SAFETY: `VALUE` is placed in the `.percpu` section.
            unsafe { $crate::cpu::percpu::PerCpuKey::new(&VALUE) }
        };

        $crate::percpu! { $($rest)* }
    };
    (
        $(#[$attr:meta])*
        $vis:vis static $name:ident: $ty:ty;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        $vis static $name: $crate::cpu::percpu::PerCpuKey<$ty> = {
            #[unsafe(link_section = ".percpu")]
            static VALUE: $crate::cpu::percpu::PerCpuStorage<$ty> =
                $crate::cpu::percpu::PerCpuStorage::uninit();
            // SAFETY: `VALUE` is placed in the `.percpu` section.
            unsafe { $crate::cpu::percpu::PerCpuKey::new(&VALUE) }
        };

        $crate::percpu! { $($rest)* }
    };
    (
        $(#[$attr:meta])*
        $vis:vis static $name:ident: $ty:ty = $value:expr;
        $($rest:tt)*
    ) => {
        $(#[$attr])*
        $vis static $name: $crate::cpu::percpu::PerCpuKey<$ty> = {
            #[unsafe(link_section = ".percpu")]
            static VALUE: $crate::cpu::percpu::PerCpuStorage<$ty> =
                $crate::cpu::percpu::PerCpuStorage::new($value);
            // SAFETY: `VALUE` is placed in the `.percpu` section.
            unsafe { $crate::cpu::percpu::PerCpuKey::new(&VALUE) }
        };

        $crate::percpu! { $($rest)* }
    };
}

#[cfg(all(test, not(test_in_svsm)))]
mod tests {
    use core::ptr;
    use core::sync::atomic::{AtomicUsize, Ordering};

    percpu! {
        static TEST_VALUE: AtomicUsize = AtomicUsize::new(7);
        static ALIGNED_VALUE: Align64 = Align64([0; 64]);
        static RUNTIME_VALUE: AtomicUsize;
        static UNINITIALIZED_VALUE: AtomicUsize;
    }

    #[repr(align(64))]
    struct Align64([u8; 64]);

    #[test]
    fn test_initialized_key() {
        assert_eq!(TEST_VALUE.with(|value| value.load(Ordering::Relaxed)), 7);
        assert_eq!(TEST_VALUE.with(|_| 42), 42);
    }

    #[test]
    fn test_storage_alignment() {
        ALIGNED_VALUE.with(|value| {
            assert_eq!(ptr::from_ref(value) as usize % 64, 0);
            assert_eq!(value.0, [0; 64]);
        });
    }

    #[test]
    fn test_runtime_initialization() {
        assert!(!RUNTIME_VALUE.is_initialized());
        assert!(RUNTIME_VALUE.init(AtomicUsize::new(11)).is_ok());
        assert!(RUNTIME_VALUE.is_initialized());
        assert_eq!(
            RUNTIME_VALUE.with(|value| value.load(Ordering::Relaxed)),
            11
        );

        assert!(RUNTIME_VALUE.init(AtomicUsize::new(12)).is_err());
    }

    #[test]
    fn test_try_with_uninitialized() {
        assert!(UNINITIALIZED_VALUE.try_with(|_| ()).is_none());
    }

    #[test]
    #[should_panic(expected = "per-CPU variable is not initialized")]
    fn test_uninitialized_access_panics() {
        UNINITIALIZED_VALUE.with(|_| ());
    }
}

#[cfg(all(test, test_in_svsm))]
mod svsm_tests {
    use super::{percpu_section_base, try_current_cpu_index};
    use core::sync::atomic::{AtomicUsize, Ordering};

    use crate::cpu::percpu::PERCPU_AREAS;
    use crate::cpu::smp::this_cpu_shared;
    use crate::mm::pagetable::with_pgtable;
    use crate::task::set_affinity;

    percpu! {
        static TEST_VALUE: AtomicUsize = AtomicUsize::new(7);
        static CPU_LOCAL_VALUE: AtomicUsize = AtomicUsize::new(0);
        static RUNTIME_VALUE: AtomicUsize;
    }

    #[test]
    fn test_initialized_key() {
        TEST_VALUE.with(|value| {
            assert_eq!(value.load(Ordering::Relaxed), 7);
            value.store(9, Ordering::Relaxed);
            assert_eq!(value.load(Ordering::Relaxed), 9);
        });
    }

    #[test]
    fn test_cpu_local_values() {
        let original_cpu = this_cpu_shared().cpu_index();
        let cpu_count = PERCPU_AREAS.len();

        for cpu in 0..cpu_count {
            set_affinity(cpu);
            assert_eq!(try_current_cpu_index(), Some(cpu));
            with_pgtable(|pgtable| {
                for index in 0..cpu_count {
                    let mapped = pgtable.phys_addr(percpu_section_base(index)).is_ok();
                    assert_eq!(mapped, index == cpu);
                }
            });
            CPU_LOCAL_VALUE.with(|value| {
                assert_eq!(value.load(Ordering::Relaxed), 0);
                value.store(cpu + 1, Ordering::Relaxed);
            });

            assert!(!RUNTIME_VALUE.is_initialized());
            assert!(RUNTIME_VALUE.init(AtomicUsize::new(cpu + 10)).is_ok());
            assert!(RUNTIME_VALUE.init(AtomicUsize::new(0)).is_err());
        }

        for cpu in 0..cpu_count {
            set_affinity(cpu);
            assert_eq!(
                CPU_LOCAL_VALUE.with(|value| value.load(Ordering::Relaxed)),
                cpu + 1
            );
            assert_eq!(
                RUNTIME_VALUE.with(|value| value.load(Ordering::Relaxed)),
                cpu + 10
            );
        }

        set_affinity(original_cpu);
    }
}
