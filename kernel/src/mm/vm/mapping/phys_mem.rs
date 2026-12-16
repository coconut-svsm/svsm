// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

use crate::address::{Address, PhysAddr};
use crate::error::SvsmError;
use crate::mm::pagetable::PTEntryFlags;

use super::{Mapping, VirtualMapping};

extern crate alloc;
use alloc::sync::Arc;

/// Map physically contiguous memory
#[derive(Debug, Clone, Copy)]
pub struct VMPhysMem {
    /// Physical base address to map
    base: PhysAddr,
    /// Number of bytes to map
    size: usize,
    /// Whether mapping is writable
    writable: bool,
}

impl VMPhysMem {
    /// Create a mapping for a nonempty, page-aligned physical range.
    ///
    /// # Errors
    /// Returns [`SvsmError::InvalidAddress`] if the range is empty, misaligned,
    /// or its end overflows.
    pub fn new_mapping(base: PhysAddr, size: usize, writable: bool) -> Result<Mapping, SvsmError> {
        if size == 0
            || !base.is_page_aligned()
            || base
                .checked_add(size)
                .is_none_or(|end| !end.is_page_aligned())
        {
            return Err(SvsmError::InvalidAddress);
        }
        Ok(Arc::new(Self {
            base,
            size,
            writable,
        }))
    }
}

impl VirtualMapping for VMPhysMem {
    fn mapping_size(&self) -> usize {
        self.size
    }

    fn map(&self, offset: usize) -> Option<PhysAddr> {
        if offset < self.size {
            Some((self.base + offset).page_align())
        } else {
            None
        }
    }

    fn pt_flags(&self, _offset: usize) -> PTEntryFlags {
        PTEntryFlags::NX
            | PTEntryFlags::ACCESSED
            | if self.writable {
                PTEntryFlags::WRITABLE | PTEntryFlags::DIRTY
            } else {
                PTEntryFlags::empty()
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PAGE_SIZE;

    #[test]
    fn new_mapping_rejects_invalid_ranges() {
        let last_page = PhysAddr::from(usize::MAX).page_align();
        for (base, size) in [
            (PhysAddr::from(0usize), 0),
            (PhysAddr::from(1usize), PAGE_SIZE),
            (PhysAddr::from(0usize), PAGE_SIZE - 1),
            (last_page, PAGE_SIZE),
        ] {
            assert!(matches!(
                VMPhysMem::new_mapping(base, size, false),
                Err(SvsmError::InvalidAddress)
            ));
        }
    }
}
