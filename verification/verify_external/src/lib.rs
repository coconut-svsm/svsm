// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation
//
// Author: Ziqiao Zhou <ziqiaozhou@microsoft.com>
//
// Goal: This crate provides specifications for external, unverified libraries.
// These specifications are placeholders, and the number of verification targets
// should always remain zero since these libraries are not formally verified.
// Why: While vstd defines some specifications for std/core, these are
// incomplete. SVSM may also rely on other unverified crates, which necessitates
// these specifications.

#![no_std]
#![allow(unused_braces)]
#![allow(unexpected_cfgs)]
#![cfg_attr(verus_keep_ghost, feature(sized_hierarchy))]

// Add spec for convert traits
pub mod convert;

pub mod hw_spec;

pub mod ptr;

use verus_builtin_macros::*;

verus! {
#[cfg_attr(verus_keep_ghost, verifier::broadcast_use_by_default_when_this_crate_is_imported)]
pub broadcast group external_axiom {
    vstd::std_specs::ptr::axiom_nonnull_addr_nonzero,
}
}
