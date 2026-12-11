// SPDX-License-Identifier: MIT
//
// Copyright (c) 2024 SUSE LLC
//
// Author: Joerg Roedel <jroedel@suse.de>

#![cfg_attr(all(not(test), target_os = "none"), no_std)]

pub mod locking;
pub mod logging;
pub mod startup;

pub use locking::*;
pub use logging::*;
pub use startup::*;
pub use syscall::*;

pub use log;

#[cfg(all(feature = "test_runner", not(test), target_os = "none"))]
pub mod testing;
#[cfg(all(feature = "test_runner", not(test), target_os = "none"))]
pub use testing::*;

#[macro_export]
macro_rules! declare_main {
    ($path:path) => {
        const _: () = {
            /// Entry point of the program. The stack pointer is not aligned
            /// like at the start of a function, so align it and call
            /// `launch_module()` with the initial stack pointer.
            /// Clear the frame pointer to end the chain of frames.
            // SAFETY: the function only aligns the stack and calls a function
            // that does not return, which is valid with any stack pointer
            // into the mapped stack.
            #[unsafe(naked)]
            #[unsafe(export_name = "_start")]
            pub extern "C" fn start() -> ! {
                core::arch::naked_asm!(
                    "xor ebp, ebp",
                    "mov rdi, rsp",
                    "and rsp, -16",
                    "call {launch}",
                    "ud2",
                    launch = sym launch_module,
                );
            }

            extern "C" fn launch_module(sp: *mut u64) -> ! {
                // SAFETY: `_start` passes the stack pointer at the entry
                // point, where the kernel set up the initial stack.
                unsafe { $crate::set_initial_sp(sp) };
                $crate::install_logger();
                let main_fn: fn() -> u32 = $path;
                let ret = main_fn();
                $crate::exit(ret);
            }
        };
    };
}

#[cfg(all(not(test), target_os = "none"))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    log::error!("Panic: {}", info);
    exit(!0);
}
