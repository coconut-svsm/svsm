// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation
//
// Author: Ziqiao Zhou <ziqiaozhou@microsoft.com>
// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Copyright (c) Microsoft Corporation
//
// Author: Ziqiao Zhou <ziqiaozhou@microsoft.com>
use vstd::arithmetic::div_mod::{
    lemma_fundamental_div_mod, lemma_fundamental_div_mod_converse,
    lemma_mod_bound as lemma_remainder_bound, lemma_mod_decreases, lemma_mod_is_zero,
    lemma_mod_multiples_basic, lemma_small_mod, lemma_sub_mod_noop_right,
};
use vstd::arithmetic::mul::{
    lemma_mul_cancels_negatives, lemma_mul_inequality, lemma_mul_is_associative,
    lemma_mul_is_commutative, lemma_mul_is_distributive_add,
    lemma_mul_is_distributive_add_other_way, lemma_mul_is_distributive_sub_other_way,
    lemma_mul_nonzero,
};
use vstd::prelude::*;

verus! {

proof fn lemma_mod_multiples_nonzero(q: int, m: int)
    requires
        m != 0,
    ensures
        (q * m) % m == 0,
{
    if m > 0 {
        lemma_mod_multiples_basic(q, m);
    } else {
        let x = q * m;
        lemma_mod_multiples_basic(-q, -m);
        lemma_mul_cancels_negatives(q, m);

        lemma_fundamental_div_mod(x, m);
        lemma_mul_cancels_negatives(m, x / m);
        lemma_mul_is_commutative(-m, -(x / m));
        lemma_fundamental_div_mod_converse(x, -m, -(x / m), x % m);
    }
}

pub proof fn lemma_modulus_product_divisibility(x: int, m: int, k: int)
    requires
        m != 0,
        k != 0,
        x % (k * m) == 0,
    ensures
        x % m == 0,
{
    lemma_mul_nonzero(k, m);
    let n = k * m;
    let i = x / n;
    lemma_fundamental_div_mod(x, n);
    lemma_mul_is_commutative(n, i);
    lemma_mul_is_associative(i, k, m);
    lemma_mod_multiples_nonzero(i * k, m);
}

pub proof fn lemma_modulus_add_sub_m(x: int, m: int)
    requires
        m != 0,
        x % m == 0,
    ensures
        x % (2 * m) != 0 ==> (((x - m) % (2 * m) == 0) && (x >= m || x <= -m)),
        (x + m) % m == 0,
        (x - m) % m == 0,
{
    let i = x / m;
    lemma_fundamental_div_mod(x, m);
    lemma_mul_is_commutative(m, i);

    lemma_mul_is_distributive_add_other_way(m, i, 1);
    lemma_mul_is_distributive_sub_other_way(m, i, 1);
    lemma_mod_multiples_nonzero(i + 1, m);
    lemma_mod_multiples_nonzero(i - 1, m);

    let j = i / 2;
    let n = 2 * m;
    lemma_fundamental_div_mod(i, 2);
    lemma_remainder_bound(i, 2);
    lemma_mul_is_associative(j, 2, m);

    if i == j * 2 {
        lemma_mod_multiples_nonzero(j, n);
    }
    if x % n != 0 {
        assert(i == j * 2 + 1);
        lemma_mul_is_distributive_add_other_way(m, j * 2, 1);
        lemma_mod_multiples_nonzero(j, n);
        assert(x - m == j * n);

        if m > 0 {
            if i >= 1 {
                lemma_mul_inequality(1, i, m);
            } else {
                lemma_mul_inequality(i, -1, m);
            }
        }
        assert(x >= m || x <= -m);
    }
}

#[verifier(inline)]
pub open spec fn align_down_ens(val: int, align: int, ret: int) -> bool {
    &&& ret % align == 0
    &&& ret <= val < ret + align
}

proof fn lemma_is_aligned_down_iff(val: int, align: int, ret: int)
    requires
        align > 0,
    ensures
        align_down_ens(val, align, ret) <==> (ret == val - val % align),
{
    lemma_remainder_bound(val, align);
    lemma_small_mod(0, align as nat);
    lemma_sub_mod_noop_right(val, val, align);

    if align_down_ens(val, align, ret) {
        lemma_sub_mod_noop_right(val, ret, align);
        lemma_small_mod((val - ret) as nat, align as nat);
    }
}

proof fn lemma_mod_bound(val: int, align: int)
    requires
        align > 0,
    ensures
        val >= 0 <==> (val - val % align) >= 0,
        0 <= val % align < align,
{
    lemma_remainder_bound(val, align);

    if val >= 0 {
        lemma_mod_decreases(val as nat, align as nat);
    }
}

pub proof fn lemma_align_down_properties(val: int, align: int, ret: int)
    requires
        align > 0,
    ensures
        align_down_ens(val, align, ret) <==> (ret == val - val % align),
        val >= 0 <==> (val - val % align) >= 0,
        0 <= val % align < align,
{
    lemma_is_aligned_down_iff(val, align, ret);
    lemma_mod_bound(val, align);

}

pub proof fn lemma_align_up_properties(val: int, align: int, ret: int)
    requires
        align > 0,
        val % align == 0 ==> val == ret,
        val % align != 0 ==> ret == val + align - val % align,
    ensures
        val % align == 0 ==> val == ret,
        val % align != 0 ==> ret / align == val / align + 1,
        ret >= val,
        val > 0 ==> ret >= align,
        ret % align == 0,
{
    lemma_align_down_properties(val, align, val - val % align);

    if val % align == 0 {
        if val > 0 {
            lemma_mod_is_zero(val as nat, align as nat);
        }
    } else {
        let quotient = val / align;
        lemma_fundamental_div_mod(val, align);
        lemma_mul_is_distributive_add(align, quotient, 1);
        lemma_mul_is_commutative(align, quotient + 1);
        lemma_fundamental_div_mod_converse(ret, align, quotient + 1, 0);
    }
}

} // verus!
