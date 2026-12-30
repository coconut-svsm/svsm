// SPDX-License-Identifier: MIT
//
// Copyright (c) 2026 Advanced Micro Devices, Inc
//
// Author: Mahmoud Nagy Adam <madam@amd.com>

//! The initial stack of a user task, which a Linux program reads at its entry
//! point: the arguments, the environment and the auxiliary vector.

extern crate alloc;

use super::TaskError;
use crate::address::{Address, VirtAddr};
use crate::error::SvsmError;
use alloc::vec;
use alloc::vec::Vec;
use syscall::{AT_EXECFN, AT_NULL, AT_RANDOM};

/// Number of random bytes that `AT_RANDOM` points to
pub const AT_RANDOM_SIZE: usize = 16;

/// Alignment of the stack pointer at the entry point of a program
const STACK_ALIGN: usize = 16;

/// The contents of the initial stack, laid out like Linux does it. From the
/// stack pointer up, it holds:
///
/// * `argc`, the `argv` pointers and NULL, the `envp` pointers and NULL,
/// * the auxiliary vector, ending with `AT_NULL`,
/// * padding to a 16-byte boundary,
/// * the random bytes of `AT_RANDOM`, the strings of `argv`, `envp`, and the
///   path of `AT_EXECFN`, which ends at the top of the stack.
///
/// The stack pointer is 16-byte aligned.
#[derive(Debug)]
pub struct InitialStack {
    /// Stack pointer of the task.
    pub sp: VirtAddr,
    /// The words at the stack pointer.
    pub words: Vec<u64>,
    /// Address of `data`
    pub data_addr: VirtAddr,
    /// The random bytes and the strings
    pub data: Vec<u8>,
}

impl InitialStack {
    /// Lays out the initial stack of a program below `top`.
    ///
    /// # Arguments
    ///
    /// * `top` - End of the stack.
    /// * `max_size` - Maximum size of the initial stack in bytes.
    /// * `argv` - Arguments of the program, without the terminating nul.
    /// * `envp` - Environment of the program, without the terminating nul.
    /// * `execfn` - Path of the program, without the terminating nul.
    /// * `aux` - Entries of the auxiliary vector as (type, value) pairs,
    ///   except `AT_RANDOM`, `AT_EXECFN` and `AT_NULL`, which are added here.
    /// * `random` - The bytes that `AT_RANDOM` points to.
    ///
    /// # Returns
    ///
    /// The layout on success. [`SvsmError::InvalidParameter`] if a string
    /// contains a nul, [`TaskError::ArgListTooLong`] if the initial stack
    /// needs more than `max_size` bytes.
    pub fn new(
        top: VirtAddr,
        max_size: usize,
        argv: &[&[u8]],
        envp: &[&[u8]],
        execfn: &[u8],
        aux: &[(u64, u64)],
        random: &[u8; AT_RANDOM_SIZE],
    ) -> Result<Self, SvsmError> {
        let strings = || argv.iter().chain(envp).chain([&execfn]);
        if strings().any(|s| s.contains(&b'\0')) {
            return Err(SvsmError::InvalidParameter);
        }
        // Each string is copied with its terminating nul.
        let data_size = strings().map(|s| s.len() + 1).sum::<usize>() + AT_RANDOM_SIZE;
        if data_size > max_size {
            return Err(TaskError::ArgListTooLong.into());
        }

        let data_addr = top
            .checked_sub(data_size)
            .ok_or(TaskError::ArgListTooLong)?;
        let mut data = Vec::with_capacity(data_size);
        let mut string_addrs = Vec::with_capacity(strings().count());
        data.extend_from_slice(random);
        for s in strings() {
            string_addrs.push(u64::from(data_addr + data.len()));
            data.extend_from_slice(s);
            data.push(b'\0');
        }
        let (argv_addrs, rest) = string_addrs.split_at(argv.len());
        let (envp_addrs, execfn_addr) = rest.split_at(envp.len());

        // argc, then argv and envp, each ending with a NULL pointer.
        let mut words = vec![argv.len() as u64];
        words.extend_from_slice(argv_addrs);
        words.push(0);
        words.extend_from_slice(envp_addrs);
        words.push(0);
        // The auxiliary vector: key and value pairs, ending with AT_NULL.
        for &(key, value) in aux.iter().chain(&[
            (AT_RANDOM, u64::from(data_addr)),
            (AT_EXECFN, execfn_addr[0]),
            (AT_NULL, 0),
        ]) {
            words.extend_from_slice(&[key, value]);
        }

        let sp = data_addr
            .align_down(STACK_ALIGN)
            .checked_sub(words.len() * size_of::<u64>())
            .ok_or(TaskError::ArgListTooLong)?
            .align_down(STACK_ALIGN);
        if top - sp > max_size {
            return Err(TaskError::ArgListTooLong.into());
        }

        Ok(Self {
            sp,
            words,
            data_addr,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::USER_MEM_END;
    use alloc::vec;
    use syscall::{AT_PAGESZ, AT_PHNUM};

    const RANDOM: [u8; AT_RANDOM_SIZE] = [0xa5; AT_RANDOM_SIZE];

    /// Returns the memory of the initial stack, from the stack pointer to the
    /// top.
    fn memory(stack: &InitialStack, top: VirtAddr) -> Vec<u8> {
        let mut mem = vec![0; top - stack.sp];
        for (i, word) in stack.words.iter().enumerate() {
            mem[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }
        let data_offset = stack.data_addr - stack.sp;
        assert!(stack.words.len() * 8 <= data_offset);
        mem[data_offset..].copy_from_slice(&stack.data);
        mem
    }

    /// Reads the word at `addr` from the memory of an initial stack at `sp`.
    fn word(mem: &[u8], sp: VirtAddr, addr: u64) -> u64 {
        let offset = VirtAddr::from(addr) - sp;
        u64::from_le_bytes(mem[offset..offset + 8].try_into().unwrap())
    }

    /// Reads the C string at `addr` from the memory of an initial stack at `sp`.
    fn string(mem: &[u8], sp: VirtAddr, addr: u64) -> &[u8] {
        let offset = VirtAddr::from(addr) - sp;
        let len = mem[offset..].iter().position(|&b| b == 0).unwrap();
        &mem[offset..offset + len]
    }

    /// Reads an initial stack like a C library does at the entry point:
    /// returns `argv`, `envp` and the auxiliary vector without `AT_NULL`.
    #[allow(clippy::type_complexity)]
    fn parse(mem: &[u8], sp: VirtAddr) -> (Vec<&[u8]>, Vec<&[u8]>, Vec<(u64, u64)>) {
        let mut addr = u64::from(sp);
        let mut next = || {
            let value = word(mem, sp, addr);
            addr += 8;
            value
        };
        let argc = next();
        let argv = (0..argc).map(|_| string(mem, sp, next())).collect();
        assert_eq!(next(), 0);
        let mut envp = Vec::new();
        loop {
            match next() {
                0 => break,
                p => envp.push(string(mem, sp, p)),
            }
        }
        let mut aux = Vec::new();
        loop {
            match (next(), next()) {
                (AT_NULL, value) => {
                    assert_eq!(value, 0);
                    break;
                }
                entry => aux.push(entry),
            }
        }
        (argv, envp, aux)
    }

    #[test]
    fn test_initial_stack_layout() {
        let top = USER_MEM_END;
        let argv: &[&[u8]] = &[b"/bin/hello", b"", b"world"];
        let aux = [(AT_PAGESZ, 4096), (AT_PHNUM, 4)];

        // Every number of words keeps the stack pointer aligned.
        for envc in 0..4 {
            let envp: Vec<&[u8]> = [&b"A=1"[..], b"B=", b"C=3"][..envc].to_vec();
            let stack =
                InitialStack::new(top, 0x10000, argv, &envp, b"/bin/hello", &aux, &RANDOM).unwrap();
            assert!(stack.sp.is_aligned(16));
            assert!(stack.sp < top);
            assert_eq!(stack.data_addr + stack.data.len(), top);

            let mem = memory(&stack, top);
            let (argv_read, envp_read, aux_read) = parse(&mem, stack.sp);
            assert_eq!(argv_read, argv);
            assert_eq!(envp_read, envp);
            assert_eq!(&aux_read[..2], &aux);
            assert_eq!(aux_read.len(), 4);

            assert_eq!(aux_read[2].0, AT_RANDOM);
            let random = VirtAddr::from(aux_read[2].1) - stack.sp;
            assert_eq!(&mem[random..random + AT_RANDOM_SIZE], &RANDOM);

            assert_eq!(aux_read[3].0, AT_EXECFN);
            assert_eq!(string(&mem, stack.sp, aux_read[3].1), b"/bin/hello");
        }
    }

    #[test]
    fn test_initial_stack_empty() {
        let top = VirtAddr::from(0x7fff_f000usize);
        let stack = InitialStack::new(top, 0x1000, &[], &[], b"", &[], &RANDOM).unwrap();
        assert!(stack.sp.is_aligned(16));
        let mem = memory(&stack, top);
        let (argv, envp, aux) = parse(&mem, stack.sp);
        assert!(argv.is_empty());
        assert!(envp.is_empty());
        assert_eq!(aux.len(), 2);
    }

    #[test]
    fn test_initial_stack_errors() {
        let top = USER_MEM_END;
        for (argv, envp, execfn) in [
            (&[&b"a\0b"[..]][..], &[][..], &b"a"[..]),
            (&[], &[&b"A=\0"[..]][..], b"a"),
            (&[], &[], b"\0"),
        ] {
            assert!(matches!(
                InitialStack::new(top, 0x1000, argv, envp, execfn, &[], &RANDOM),
                Err(SvsmError::InvalidParameter)
            ));
        }

        // The size limit counts the strings, the words and the alignment.
        let long = [b'x'; 100];
        let stack = InitialStack::new(top, 0x1000, &[&long], &[], b"x", &[], &RANDOM).unwrap();
        let size = top - stack.sp;
        assert!(InitialStack::new(top, size, &[&long], &[], b"x", &[], &RANDOM).is_ok());
        assert!(matches!(
            InitialStack::new(top, size - 1, &[&long], &[], b"x", &[], &RANDOM),
            Err(SvsmError::Task(TaskError::ArgListTooLong))
        ));
        assert!(matches!(
            InitialStack::new(top, 16, &[&long], &[], b"x", &[], &RANDOM),
            Err(SvsmError::Task(TaskError::ArgListTooLong))
        ));
    }
}
