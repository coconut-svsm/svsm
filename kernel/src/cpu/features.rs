// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) 2022-2023, 2026 SUSE LLC
//
// Authors: Joerg Roedel <jroedel@suse.de>
//          Carlos López <clopez@suse.de>

use crate::platform::cpuid;
use crate::utils::immut_after_init::ImmutAfterInitCell;
use core::arch::x86_64::CpuidResult;
use cpufeature::CpuidFeature;
use cpufeature::CpuidRegister;
use cpufeature::leaves::{
    CET_SS, INVLPGB, INVLPGB_MAX_PAGES, PTE_CBIT_POS, X86_FEATURE_INVPCID, X86_FEATURE_PCID,
    X86_FEATURE_PGE, X86_FEATURE_SMAP, X86_FEATURE_SME, X86_FEATURE_SMEP, X86_FEATURE_UMIP,
    X86_FEATURE_X2APIC, X86_FEATURE_XMM, X86_FEATURE_XSAVE, X86_FEATURE_XSAVEOPT, XCR0_AVX,
    XCR0_SSE, XCR0_X87,
};

/// CPUID leaf 0 — CPU vendor ID string (EBX/ECX/EDX).
///
/// Not exposed under that name in the cpufeature database (leaf 0 is
/// `MAX_STD_LEAF` on EAX), so keep a local descriptor for vendor detection.
pub const CPU_VENDOR_ID: CpuidFeature = CpuidFeature {
    leaf: 0,
    subleaf: 0,
    register: CpuidRegister::Edx,
    shift: 0,
    width: 32,
};

/// Raw EAX from CPUID leaf 0x8000_0008 — processor capacity parameters.
/// Not in the cpufeature database as a full-register field (only the individual
/// bit ranges are), so keep a local descriptor for the full EAX value.
const PHYS_ADDR_SIZES: CpuidFeature = CpuidFeature {
    leaf: 0x8000_0008,
    subleaf: 0,
    register: CpuidRegister::Eax,
    shift: 0,
    width: 32,
};

/// CPUID.4000_0001:EAX — Hyper-V interface signature ("Hv#1").
const HYPERV_INTERFACE: CpuidFeature = CpuidFeature {
    leaf: 0x4000_0001,
    subleaf: 0,
    register: CpuidRegister::Eax,
    shift: 0,
    width: 32,
};

const HYPERV_INTERFACE_SIGNATURE: u32 = 0x3123_7648;

/// Cached result of a single CPUID leaf and subleaf.
#[derive(Debug)]
struct CpuidLeaf {
    leaf: u32,
    subleaf: u32,
    val: ImmutAfterInitCell<CpuidResult>,
}

impl CpuidLeaf {
    const fn new(leaf: u32, subleaf: u32) -> Self {
        Self {
            leaf,
            subleaf,
            val: ImmutAfterInitCell::uninit(),
        }
    }

    fn get_or_init(&self) -> CpuidResult {
        if let Ok(val) = self.val.try_get_inner() {
            return *val;
        }
        // Only the leaf and subleaf are used by cpuid()
        let query = CpuidFeature {
            leaf: self.leaf,
            subleaf: self.subleaf,
            register: CpuidRegister::Eax,
            shift: 0,
            width: 32,
        };
        let val = cpuid(&query).unwrap_or(CpuidResult {
            eax: 0,
            ebx: 0,
            ecx: 0,
            edx: 0,
        });
        // A failed init() means another CPU populated the cell concurrently,
        // which is always benign.
        let _ = self.val.init(val);
        val
    }
}

/// Static table of cached CPUID leaves.
static CPUID_LEAVES: [CpuidLeaf; 7] = [
    CpuidLeaf::new(0x1, 0),
    CpuidLeaf::new(0x7, 0),
    CpuidLeaf::new(0xd, 0),
    CpuidLeaf::new(0xd, 1),
    CpuidLeaf::new(0x8000_0008, 0),
    CpuidLeaf::new(0x8000_001f, 0),
    CpuidLeaf::new(0x4000_0001, 0),
];

/// Returns the leaf within [`CPUID_LEAVES`] that `feature` is read from.
/// Panics if no leaf is defined for the given feature.
const fn leaf_for_feature(feature: &CpuidFeature) -> &'static CpuidLeaf {
    // for loops and iterators are not allowed in const context
    let mut i = 0;
    while i < CPUID_LEAVES.len() {
        if CPUID_LEAVES[i].leaf == feature.leaf && CPUID_LEAVES[i].subleaf == feature.subleaf {
            return &CPUID_LEAVES[i];
        }
        i += 1;
    }
    panic!("no CPUID leaf definition for feature");
}

/// A discoverable CPU feature.
#[derive(Debug)]
struct CpuFeat {
    /// CPUID leaf for this feature.
    leaf: &'static CpuidLeaf,
    /// Location of the feature within a CPUID leaf
    feature: CpuidFeature,
    /// Function to detect if feature is present
    present: fn(&Self) -> bool,
}

impl CpuFeat {
    /// Create a new feature, considered to be present if its value is non-zero.
    const fn new(feature: CpuidFeature) -> Self {
        Self {
            leaf: leaf_for_feature(&feature),
            feature,
            present: |f| f.get() != 0,
        }
    }

    /// Set the function to use to determine if a feature is present.
    const fn with_present(mut self, present: fn(&Self) -> bool) -> Self {
        self.present = present;
        self
    }

    fn get_or_init(&self) -> u32 {
        let regs = self.leaf.get_or_init();
        self.feature
            .register
            .select(regs.eax, regs.ebx, regs.ecx, regs.edx)
    }

    /// Gets the raw value of this feature, lazily querying CPUID if
    /// the value is not cached from a previous query
    fn get(&self) -> u32 {
        let mask = ((1u64 << self.feature.width) as u32).wrapping_sub(1);
        (self.get_or_init() >> self.feature.shift) & mask
    }

    /// Checks whether this feature is available by comparing it to
    /// its expected value, lazily querying CPUID if the value is not
    /// cached from a previous query
    fn enabled(&self) -> bool {
        (self.present)(self)
    }
}

/// Macro to generate a CPU feature lookup table
macro_rules! define_cpu_feats {
    (
        $(
            $variant:ident => $feat_expr:expr
        ),* $(,)?
    ) => {

        // Feature enum to use as index
        #[repr(usize)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Feature {
            $( $variant, )*
        }

        /// The number of defined features
        const NUM_FEATS: usize = [ $( stringify!($variant) ),* ].len();

        static CPU_FEATS: [CpuFeat; NUM_FEATS] = [
            $( $feat_expr, )*
        ];
    };
}

/// Check if the given feature is enabled by comparing it to its expected
/// value.
pub fn cpu_has_feat(feat: Feature) -> bool {
    // Because of #[repr(usize)], this cast matches the array index perfectly.
    CPU_FEATS[feat as usize].enabled()
}

/// Gets the raw value of the given feature
pub fn cpu_get_feat(feat: Feature) -> u32 {
    CPU_FEATS[feat as usize].get()
}

define_cpu_feats! {
    X2Apic => CpuFeat::new(X86_FEATURE_X2APIC),
    Xsave => CpuFeat::new(X86_FEATURE_XSAVE),
    Pge => CpuFeat::new(X86_FEATURE_PGE),
    Sse1 => CpuFeat::new(X86_FEATURE_XMM),
    Smep => CpuFeat::new(X86_FEATURE_SMEP),
    Smap => CpuFeat::new(X86_FEATURE_SMAP),
    Umip => CpuFeat::new(X86_FEATURE_UMIP),
    CetSS => CpuFeat::new(CET_SS),
    Xcr0X87 => CpuFeat::new(XCR0_X87),
    Xcr0Sse => CpuFeat::new(XCR0_SSE),
    Xcr0Avx => CpuFeat::new(XCR0_AVX),
    XsaveOpt => CpuFeat::new(X86_FEATURE_XSAVEOPT),
    HyperV => CpuFeat::new(HYPERV_INTERFACE).with_present(|f| f.get() == HYPERV_INTERFACE_SIGNATURE),
    PhysAddrSizes => CpuFeat::new(PHYS_ADDR_SIZES).with_present(|_| true),
    Invlpgb => CpuFeat::new(INVLPGB),
    InvlpgbMax => CpuFeat::new(INVLPGB_MAX_PAGES).with_present(|_| cpu_has_feat(Feature::Invlpgb)),
    Sme => CpuFeat::new(X86_FEATURE_SME),
    Cbit => CpuFeat::new(PTE_CBIT_POS).with_present(|_| cpu_has_feat(Feature::Sme)),
    Pcid => CpuFeat::new(X86_FEATURE_PCID),
    Invpcid => CpuFeat::new(X86_FEATURE_INVPCID),
}
