// SPDX-License-Identifier: MIT
//
// Copyright (c) 2025 Red Hat, Inc.
//
// Author: Luigi Leonardi <leonardi@redhat.com>

extern crate alloc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use fdt::Fdt;

use virtio_drivers::transport::mmio::VirtIOHeader;
use virtio_drivers::transport::{DeviceType, Transport, mmio::MmioTransport};

use crate::address::{Address, PhysAddr};
use crate::boot_params::BootParams;
use crate::mm::{GlobalRangeGuard, map_global_range_4k_shared, pagetable::PTEntryFlags};
use crate::types::SVSM_VMPL;

/// A value that uses an MMIO mapping, together with that mapping.
///
/// Dropping a virtio device or transport resets the device through MMIO
/// writes, so the value must be dropped while the mapping is still alive.
/// `MmioMapped` keeps both in one place and its [`Drop`] implementation
/// drops the value first and the mapping second, so the order does not
/// depend on how fields are declared in the structures that hold it.
///
/// Use [`MmioMapped::try_map`] to turn the wrapped value into something
/// else (e.g. a transport into a device) without separating it from the
/// mapping.
#[derive(Debug)]
pub struct MmioMapped<T, M = GlobalRangeGuard> {
    // Always `Some` until the wrapper is dropped or consumed by `try_map`.
    inner: Option<(T, M)>,
}

impl<T, M> MmioMapped<T, M> {
    fn new(value: T, mapping: M) -> Self {
        Self {
            inner: Some((value, mapping)),
        }
    }

    /// Converts the wrapped value with `f`, keeping the same mapping.
    ///
    /// If `f` fails, the mapping is released after `f` has returned, so any
    /// value consumed by `f` has already been dropped.
    pub fn try_map<U, E>(
        mut self,
        f: impl FnOnce(T) -> Result<U, E>,
    ) -> Result<MmioMapped<U, M>, E> {
        let (value, mapping) = self.inner.take().unwrap();
        let value = f(value)?;
        Ok(MmioMapped::new(value, mapping))
    }
}

impl<T, M> Deref for MmioMapped<T, M> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.inner.as_ref().unwrap().0
    }
}

impl<T, M> DerefMut for MmioMapped<T, M> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner.as_mut().unwrap().0
    }
}

impl<T, M> Drop for MmioMapped<T, M> {
    fn drop(&mut self) {
        if let Some((value, mapping)) = self.inner.take() {
            // The value may access the device on drop, so it must go first.
            drop(value);
            drop(mapping);
        }
    }
}

/// A probed virtio-MMIO transport together with the mapping of its
/// registers.
pub type MmioSlot = MmioMapped<MmioTransport<'static>>;

#[derive(Debug, Default)]
pub struct MmioSlots {
    slots: Vec<MmioSlot>,
}

#[derive(Debug)]
struct MmioRegion {
    address: usize,
    size: usize,
}

/// Parses the device tree to extract base addresses and size of virtio-MMIO
/// devices. Devices without a `plane` property are always included; devices
/// with a `plane` property are included only if it matches [`SVSM_VMPL`].
fn get_virtio_mmio_addresses(device_tree: Fdt<'_>) -> Vec<MmioRegion> {
    device_tree
        .all_nodes()
        .filter(|dev| {
            dev.compatible()
                .is_some_and(|c| c.all().any(|c| c == "virtio,mmio"))
        })
        .filter(|dev| {
            let Some(prop) = dev.property("plane") else {
                return true;
            };
            let Some(plane) = prop.as_usize() else {
                log::warn!("virtio-mmio: malformed 'plane' property, skipping");
                return false;
            };
            plane == SVSM_VMPL
        })
        .filter_map(|element| {
            let reg_value = element.reg()?.next()?;

            Some(MmioRegion {
                address: reg_value.starting_address as usize,
                size: reg_value.size?,
            })
        })
        .collect()
}

/// Probes and enumerates all virtio-MMIO devices available in the system.
///
/// This function parses the device tree to discover virtio-MMIO device
/// addresses and maps their MMIO regions.
///
/// # Usage
///
/// This function is typically called once during early system initialization
/// to discover all available virtio devices. Each slot in the returned collection
/// should be consumed exactly once by calling [`MmioSlots::pop_slot`], as each
/// slot represents exclusive ownership of a device's MMIO region.
///
/// # Returns
///
/// Returns an [`MmioSlots`] collection containing all discovered virtio-MMIO devices.
/// Returns an empty collection if no devices are found or if the device tree
/// is unavailable.
pub fn probe_mmio_slots(boot_params: &BootParams<'_>) -> MmioSlots {
    let Ok(parsed_dt) = Fdt::new(boot_params.get_device_tree()) else {
        log::warn!("MmioSlots: Failed to parse device tree");
        return MmioSlots::default();
    };

    let dev = get_virtio_mmio_addresses(parsed_dt);
    let mut slots = Vec::with_capacity(dev.len());

    for slot in dev {
        let phys_addr = PhysAddr::from(slot.address);
        let page_base = phys_addr.page_align();
        let page_offset = phys_addr.page_offset();

        if !phys_addr.is_aligned_to::<VirtIOHeader>() {
            log::warn!("MmioSlots: MMIO device at {phys_addr:x} is not properly aligned");
            continue;
        }

        if phys_addr.crosses_page(slot.size) {
            log::warn!("MmioSlots: MMIO device region at {phys_addr:x} crosses a page boundary");
            continue;
        }

        // If multiple devices reside in the same page, each gets its own
        // mapping, which is slightly wasteful but avoids shared-ownership
        // complexity.
        let Ok(mem) = map_global_range_4k_shared(page_base, slot.size, PTEntryFlags::data()) else {
            log::warn!("MmioSlots: Failed to map MMIO region at {:x}", slot.address);
            continue;
        };

        // Not expected to fail, because mem exists.
        let header = NonNull::new((mem.addr() + page_offset).as_mut_ptr()).unwrap();

        // SAFETY: The address is valid, mapped by `map_global_range_4k_shared`, and verified
        // to be VirtIOHeader-aligned by the guard above.
        // The memory region has the same lifetime of the MmioSlot structure which will be consumed by the driver.
        let Ok(transport) = (unsafe { MmioTransport::new(header, slot.size) }) else {
            // Currently QEMU advertises _all_ slots, regardless they are empty or not.
            log::debug!("MmioSlots: {:x} empty", slot.address);
            continue;
        };

        log::info!(
            "MmioSlots: Found {:?} at {:x}",
            transport.device_type(),
            slot.address
        );

        slots.push(MmioSlot::new(transport, mem));
    }

    MmioSlots { slots }
}

impl MmioSlots {
    /// Retrieves and removes the first available MMIO slot matching the specified device type.
    ///
    /// This method consumes the slot. Once retrieved, the slot is removed
    /// from the array and cannot be obtained again. This ensures each
    /// virtio device is initialized exactly once and forbids driver unloading.
    ///
    /// # Arguments
    ///
    /// * `virtio_type` - The virtio device type to search for
    ///
    /// # Returns
    ///
    /// * `Some(MmioSlot)` - The first matching slot
    /// * `None` - No slot matching the requested device type was found
    pub fn pop_slot(&mut self, virtio_type: DeviceType) -> Option<MmioSlot> {
        let pos = self
            .slots
            .iter()
            .position(|slot| slot.device_type() == virtio_type)?;
        Some(self.slots.remove(pos))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct Recorder<'a> {
        name: &'static str,
        log: &'a RefCell<Vec<&'static str>>,
    }

    impl Drop for Recorder<'_> {
        fn drop(&mut self) {
            self.log.borrow_mut().push(self.name);
        }
    }

    fn mapped<'a>(log: &'a RefCell<Vec<&'static str>>) -> MmioMapped<Recorder<'a>, Recorder<'a>> {
        MmioMapped::new(
            Recorder { name: "value", log },
            Recorder {
                name: "mapping",
                log,
            },
        )
    }

    #[test]
    fn value_dropped_before_mapping() {
        let log = RefCell::new(Vec::new());
        drop(mapped(&log));
        assert_eq!(*log.borrow(), ["value", "mapping"]);
    }

    #[test]
    fn try_map_keeps_mapping() {
        let log = RefCell::new(Vec::new());
        let m = mapped(&log)
            .try_map(|v| {
                Ok::<_, ()>((
                    v,
                    Recorder {
                        name: "device",
                        log: &log,
                    },
                ))
            })
            .unwrap();
        assert!(log.borrow().is_empty());
        drop(m);
        assert_eq!(*log.borrow(), ["value", "device", "mapping"]);
    }

    #[test]
    fn try_map_error_drops_value_before_mapping() {
        let log = RefCell::new(Vec::new());
        let res = mapped(&log).try_map(|v| {
            drop(v);
            Err::<(), _>(())
        });
        assert!(res.is_err());
        assert_eq!(*log.borrow(), ["value", "mapping"]);
    }
}
