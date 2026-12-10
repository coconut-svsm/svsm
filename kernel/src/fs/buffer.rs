// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

extern crate alloc;
use crate::address::{Address, VirtAddr};
#[cfg(feature = "enable-console-log")]
use crate::console::console_write;
use crate::error::SvsmError;
use crate::fs::FsError;
use crate::fs::log_buffer::log_write;
use crate::mm::guestmem::UserPtr;
use crate::mm::{copy_from_user, copy_to_user};
use crate::types::PAGE_SIZE;
use alloc::string::String;
use alloc::vec::Vec;
use core::{cmp, mem};

pub trait Buffer {
    /// Copy data from the buffer into a slice
    ///
    /// # Arguments
    ///
    /// - `buf`: Destination slice for data.
    /// - `offset`: Offset into the buffer to start copying from.
    ///
    /// # Returns
    ///
    /// A `usize` representing the number of bytes copied on success, or
    /// [`SvsmError`] on failure. Not that the content of `buf` is undefined on
    /// failure.
    fn read_buffer(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError>;

    /// Copy data from a slice into the Buffer
    ///
    /// # Arguments
    ///
    /// - `buf`: Source slice for data.
    /// - `offset`: Offset into the buffer to start copying to.
    ///
    /// # Returns
    ///
    /// A `usize` representing the number of bytes copied on success, or
    /// [`SvsmError`] on failure.
    fn write_buffer(&mut self, _buf: &[u8], _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    /// Total number of bytes represented by this buffer.
    ///
    /// # Returns
    ///
    /// Total number of bytes that can be copied from/to the buffer.
    fn size(&self) -> usize;
}

/// Struct to add a [`Buffer`] interface to a mutable `&[u8]` slice
#[derive(Debug)]
pub struct SliceMutRefBuffer<'a> {
    slice: &'a mut [u8],
}

impl<'a> SliceMutRefBuffer<'a> {
    pub fn new(slice: &'a mut [u8]) -> Self {
        Self { slice }
    }
}

impl Buffer for SliceMutRefBuffer<'_> {
    fn read_buffer(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError> {
        let size = cmp::min(buf.len(), self.slice.len() - offset);
        buf[..size].clone_from_slice(&self.slice[offset..offset + size]);
        Ok(size)
    }

    fn write_buffer(&mut self, buf: &[u8], offset: usize) -> Result<usize, SvsmError> {
        let size = cmp::min(buf.len(), self.slice.len() - offset);
        self.slice[offset..offset + size].clone_from_slice(&buf[..size]);
        Ok(size)
    }

    fn size(&self) -> usize {
        self.slice.len()
    }
}

#[derive(Debug)]
/// Struct to add a [`Buffer`] interface to a non-mutable `&[u8]` slice
pub struct SliceRefBuffer<'a> {
    slice: &'a [u8],
}

impl<'a> SliceRefBuffer<'a> {
    pub fn new(slice: &'a [u8]) -> Self {
        Self { slice }
    }
}

impl Buffer for SliceRefBuffer<'_> {
    fn read_buffer(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError> {
        let size = cmp::min(buf.len(), self.slice.len() - offset);
        buf[..size].clone_from_slice(&self.slice[offset..offset + size]);
        Ok(size)
    }

    fn size(&self) -> usize {
        self.slice.len()
    }
}

#[derive(Debug)]
pub struct UserBuffer {
    addr: VirtAddr,
    size: usize,
}

impl UserBuffer {
    pub fn new(addr: VirtAddr, size: usize) -> Self {
        Self { addr, size }
    }
}

impl Buffer for UserBuffer {
    fn read_buffer(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError> {
        let size = cmp::min(buf.len(), self.size.checked_sub(offset).unwrap());
        if size > 0 {
            copy_from_user(self.addr + offset, &mut buf[..size])?;
        }
        Ok(size)
    }

    fn write_buffer(&mut self, buf: &[u8], offset: usize) -> Result<usize, SvsmError> {
        let size = cmp::min(buf.len(), self.size.checked_sub(offset).unwrap());
        if size > 0 {
            copy_to_user(&buf[..size], self.addr + offset)?;
        }
        Ok(size)
    }

    fn size(&self) -> usize {
        self.size
    }
}

/// A [`Buffer`] made of several buffers in user memory, one after the other,
/// like the `iovec` array of the Linux `writev()` system call.
#[derive(Debug)]
pub struct UserIoVecBuffer {
    /// Start and length of each buffer that is not empty.
    segments: Vec<(VirtAddr, usize)>,
    size: usize,
}

impl UserIoVecBuffer {
    /// Makes a buffer of `segments`, the start and the length of each
    /// buffer. Each buffer must be in user memory, so that an address that
    /// cannot be written fails before anything is copied; only a fault while
    /// copying can stop the copy halfway.
    ///
    /// # Returns
    ///
    /// The buffer on success, [`SvsmError::InvalidAddress`] if a buffer is
    /// not in user memory, and [`SvsmError::InvalidParameter`] if the total
    /// length overflows.
    pub fn new(segments: impl IntoIterator<Item = (VirtAddr, usize)>) -> Result<Self, SvsmError> {
        let mut size: usize = 0;
        let segments = segments
            .into_iter()
            .filter(|&(_, len)| len != 0)
            .map(|(addr, len)| {
                UserPtr::<[u8]>::new(addr, len)?;
                size = size.checked_add(len).ok_or(SvsmError::InvalidParameter)?;
                Ok((addr, len))
            })
            .collect::<Result<Vec<_>, SvsmError>>()?;
        Ok(Self { segments, size })
    }
}

impl Buffer for UserIoVecBuffer {
    /// Copies from the buffers, up to the first fault in user memory, which
    /// is only an error if nothing was copied.
    fn read_buffer(&self, buf: &mut [u8], offset: usize) -> Result<usize, SvsmError> {
        let mut skip = offset;
        let mut copied = 0;
        for &(addr, len) in &self.segments {
            if copied == buf.len() {
                break;
            }
            if skip >= len {
                skip -= len;
                continue;
            }
            let mut src = addr + skip;
            let mut left = cmp::min(len - skip, buf.len() - copied);
            skip = 0;
            // Copy up to each page boundary, so that the bytes before a
            // page that faults are copied.
            while left > 0 {
                let chunk = cmp::min(left, PAGE_SIZE - src.page_offset());
                if let Err(err) = copy_from_user(src, &mut buf[copied..copied + chunk]) {
                    return if copied > 0 { Ok(copied) } else { Err(err) };
                }
                copied += chunk;
                src = src + chunk;
                left -= chunk;
            }
        }
        Ok(copied)
    }

    fn size(&self) -> usize {
        self.size
    }
}

// With the value of 224 the Buffer struct will be exactly 256 bytes
// large, avoiding memory waste due to internal fragmentation.
const LINE_BUFFER_SIZE: usize = 224;

#[derive(Debug)]
pub struct LineBuffer {
    prefix: String,
    buffer: [u8; LINE_BUFFER_SIZE],
    fill: usize,
}

const _: () = assert!(mem::size_of::<LineBuffer>() == 256);

impl LineBuffer {
    pub fn new<S: AsRef<str>>(component: S) -> Self {
        Self {
            prefix: Self::prefix(component.as_ref()),
            buffer: [0u8; LINE_BUFFER_SIZE],
            fill: 0,
        }
    }

    fn prefix(component: &str) -> String {
        let mut prefix = String::from("[");
        prefix.push_str(component);
        prefix.push_str("] ");
        prefix
    }

    /// Changes the component that prefixes the lines, including a line that
    /// is not complete yet.
    pub fn set_component(&mut self, component: &str) {
        self.prefix = Self::prefix(component);
    }

    fn push(&mut self, b: u8) -> Result<(), SvsmError> {
        let newline: u8 = '\n'.try_into().unwrap();

        if self.fill + 1 == LINE_BUFFER_SIZE {
            self.buffer[self.fill] = newline;
            self.fill += 1;
            self.flush()?;
        }

        let index = self.fill;
        self.buffer[index] = b;
        self.fill += 1;
        if b == newline {
            self.flush()?;
        }

        Ok(())
    }

    fn flush(&mut self) -> Result<(), SvsmError> {
        let _ = log_write(self.prefix.as_bytes())?;
        let _ = log_write(&self.buffer[..self.fill])?;

        #[cfg(feature = "enable-console-log")]
        {
            console_write(self.prefix.as_bytes());
            console_write(&self.buffer[..self.fill]);
        }
        self.fill = 0;
        Ok(())
    }

    pub fn linebuf_write(&mut self, buffer: &dyn Buffer) -> Result<usize, SvsmError> {
        let len = buffer.size();
        let mut offset: usize = 0;

        while offset < len {
            let mut kernel_buffer: [u8; 16] = [0u8; 16];
            let read = match buffer.read_buffer(&mut kernel_buffer, offset) {
                Ok(read) => read,
                Err(_) if offset > 0 => break,
                Err(_) => return Err(SvsmError::LogError),
            };
            self.write_buffer(&kernel_buffer[0..read], 0)?;
            offset += read;
        }

        Ok(offset)
    }
}

impl Buffer for LineBuffer {
    fn read_buffer(&self, _buf: &mut [u8], _offset: usize) -> Result<usize, SvsmError> {
        Err(SvsmError::FileSystem(FsError::not_supported()))
    }

    fn write_buffer(&mut self, buf: &[u8], _offset: usize) -> Result<usize, SvsmError> {
        for c in buf.iter() {
            self.push(*c)?;
        }

        Ok(buf.len())
    }

    fn size(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::USER_MEM_END;

    #[test]
    fn test_user_iovec_buffer_new() {
        let user = VirtAddr::from(0x1000usize);

        // Empty buffers are skipped and add nothing.
        let buffer = UserIoVecBuffer::new([(user, 8), (USER_MEM_END, 0), (user, 4)]).unwrap();
        assert_eq!(buffer.size(), 12);
        assert_eq!(buffer.segments.len(), 2);

        // A buffer that is not in user memory is refused, also after a good one.
        let err = UserIoVecBuffer::new([(user, 8), (USER_MEM_END, 8)]).unwrap_err();
        assert!(matches!(err, SvsmError::InvalidAddress));
        let err = UserIoVecBuffer::new([(USER_MEM_END - 4, 8)]).unwrap_err();
        assert!(matches!(err, SvsmError::InvalidAddress));
    }
}
