use core::{cfg_select, mem::MaybeUninit};

use super::{
    context::{ECMultContext, ECMULT_TABLE_SIZE_A, WINDOW_A, WINDOW_G, WNAF_BITS},
    field::FieldElement,
    points::{Affine, Jacobian},
    scalars::Scalar,
    Secp256k1Err,
};

// The recovery has two interfaces. The one from bytes (`recover_from_bytes` and the functions
// named after it) takes the digest, `r` and `s` as big-endian integers and names no type of
// `k256`; the one from the types of `k256` (`recover` and the functions named after it) is kept
// for the callers that hold them. Both end in `recover_from_scalars`.

/// The bit of a recovery id that tells the parity of the `y` of the signature's point
pub const RECOVERY_ID_Y_IS_ODD: u8 = 1;
/// The bit of a recovery id that tells that the `x` of the signature's point is `r + order`
pub const RECOVERY_ID_X_IS_REDUCED: u8 = 2;

/// The order of the group, big-endian
const ORDER_BYTES: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// The public key of the signature `(r, s)` of `digest`, all three big-endian integers, with
/// the recovery id of SEC 1: bit 0 ([`RECOVERY_ID_Y_IS_ODD`]) is the parity of the `y` of the
/// signature's point, bit 1 ([`RECOVERY_ID_X_IS_REDUCED`]) tells that its `x` is `r + order`.
/// `r` and `s` must be in `[1, order - 1]` and the id in `[0, 3]`; the digest is reduced
/// modulo the order. The key is read with [`Affine::write_coordinates`].
#[cfg(feature = "secp256k1-static-context")]
pub fn recover_from_bytes(
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    recovery_id: u8,
) -> Result<Affine, Secp256k1Err> {
    use super::context::ECRECOVER_CONTEXT;

    recover_from_bytes_with_context(digest, r, s, recovery_id, &ECRECOVER_CONTEXT)
}

/// [`recover_from_bytes`] on the caller's multiplication context
pub fn recover_from_bytes_with_context(
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    recovery_id: u8,
    context: &ECMultContext,
) -> Result<Affine, Secp256k1Err> {
    recover_from_bytes_with_context_and_hooks(
        digest,
        r,
        s,
        recovery_id,
        context,
        &mut super::hooks::DefaultSecp256k1Hooks,
    )
}

/// [`recover_from_bytes`] on the caller's multiplication context and hooks
pub fn recover_from_bytes_with_context_and_hooks<H: super::hooks::Secp256k1Hooks>(
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    recovery_id: u8,
    context: &ECMultContext,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    if recovery_id > (RECOVERY_ID_Y_IS_ODD | RECOVERY_ID_X_IS_REDUCED) {
        return Err(Secp256k1Err::InvalidParams);
    }
    let sigr = Scalar::from_be_bytes_checked(r).ok_or(Secp256k1Err::InvalidParams)?;
    let sigs = Scalar::from_be_bytes_checked(s).ok_or(Secp256k1Err::InvalidParams)?;
    if sigr.is_zero() || sigs.is_zero() {
        return Err(Secp256k1Err::InvalidParams);
    }
    let message = Scalar::from_be_bytes_reduced(digest);

    recover_from_scalars(
        sigr,
        sigs,
        message,
        r,
        recovery_id & RECOVERY_ID_Y_IS_ODD != 0,
        recovery_id & RECOVERY_ID_X_IS_REDUCED != 0,
        context,
        hooks,
    )
}

/// The recovery as the `ecrecover` of Ethereum takes it, from big-endian bytes: `r` and `s` must
/// be in `[1, order - 1]`, the digest is reduced modulo the order, and the point of the
/// signature is the one with the coordinate `x = r` (not `r + order`) and the `y` of the
/// given parity. It is [`recover_from_bytes`] of the recovery id `y_is_odd as u8`, on the
/// caller's hooks.
#[cfg(feature = "secp256k1-static-context")]
pub fn recover_from_bytes_with_hooks<H: super::hooks::Secp256k1Hooks>(
    digest: &[u8; 32],
    r: &[u8; 32],
    s: &[u8; 32],
    y_is_odd: bool,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    use super::context::ECRECOVER_CONTEXT;

    recover_from_bytes_with_context_and_hooks(
        digest,
        r,
        s,
        u8::from(y_is_odd),
        &ECRECOVER_CONTEXT,
        hooks,
    )
}

#[cfg(feature = "secp256k1-static-context")]
pub fn recover(
    message: &k256::Scalar,
    signature: &k256::ecdsa::Signature,
    recovery_id: &k256::ecdsa::RecoveryId,
) -> Result<Affine, Secp256k1Err> {
    use super::context::ECRECOVER_CONTEXT;

    recover_with_context(message, signature, recovery_id, &ECRECOVER_CONTEXT)
}

pub fn recover_with_context(
    message: &k256::Scalar,
    signature: &k256::ecdsa::Signature,
    recovery_id: &k256::ecdsa::RecoveryId,
    context: &ECMultContext,
) -> Result<Affine, Secp256k1Err> {
    recover_with_context_and_hooks(
        message,
        signature,
        recovery_id,
        context,
        &mut super::hooks::DefaultSecp256k1Hooks,
    )
}

#[cfg(feature = "secp256k1-static-context")]
pub fn recover_with_hooks<H: super::hooks::Secp256k1Hooks>(
    message: &k256::Scalar,
    signature: &k256::ecdsa::Signature,
    recovery_id: &k256::ecdsa::RecoveryId,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    use super::context::ECRECOVER_CONTEXT;

    recover_with_context_and_hooks(message, signature, recovery_id, &ECRECOVER_CONTEXT, hooks)
}

pub fn recover_with_context_and_hooks<H: super::hooks::Secp256k1Hooks>(
    message: &k256::Scalar,
    signature: &k256::ecdsa::Signature,
    recovery_id: &k256::ecdsa::RecoveryId,
    context: &ECMultContext,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    // the signature's scalars are in `[1, order - 1]` by the type
    let (sigr, sigs) = Scalar::from_signature(signature);
    let message = Scalar::from_k256_scalar(*message);

    recover_from_scalars(
        sigr,
        sigs,
        message,
        &sigr.to_be_bytes(),
        recovery_id.is_y_odd(),
        recovery_id.is_x_reduced(),
        context,
        hooks,
    )
}

/// The recovery from the scalars of the signature and of the digest. `r` is `sigr` as a
/// big-endian integer below the order: the `x` of the signature's point is read from it,
/// because it is an element of the base field, not of the scalars.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn recover_from_scalars<H: super::hooks::Secp256k1Hooks>(
    sigr: Scalar,
    sigs: Scalar,
    message: Scalar,
    r: &[u8; 32],
    y_is_odd: bool,
    x_is_reduced: bool,
    context: &ECMultContext,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    // `r` is below the order, which is below the modulus of the base field; `r + order` may
    // be above it
    let x = if x_is_reduced {
        let restored = add_order(r).ok_or(Secp256k1Err::OperationOverflow)?;
        FieldElement::from_bytes(&restored)
    } else {
        FieldElement::from_bytes(r)
    }
    .ok_or(Secp256k1Err::InvalidParams)?;
    let x = Affine::lift_x_with_hooks(&x, y_is_odd, hooks).ok_or(Secp256k1Err::InvalidParams)?;

    recover_from_point(&x, sigr, sigs, message, context, hooks)
}

/// `value + order` for big-endian integers, `None` if it does not fit 256 bits. Only a
/// signature whose point has `x` at or above the order takes it, one in about `2^127`.
#[cold]
fn add_order(value: &[u8; 32]) -> Option<[u8; 32]> {
    let mut sum = [0u8; 32];
    let mut carry = 0u16;
    for i in (0..32).rev() {
        let digit = u16::from(value[i]) + u16::from(ORDER_BYTES[i]) + carry;
        sum[i] = digit as u8;
        carry = digit >> 8;
    }
    (carry == 0).then_some(sum)
}

/// `(s / r) x - (message / r) g` for the point `x` of the signature: checked against the
/// hook's witness when there is one (see `recover_witnessed`), computed otherwise.
///
/// # Panics
///
/// If the hook's witness does not check out. An honest witness always does, and a hook answers
/// `None` when it has none (the key is the point at infinity), so a wrong witness is a broken
/// prover: it must stop the computation, not turn a valid signature into a failed recovery.
#[inline(always)]
fn recover_from_point<H: super::hooks::Secp256k1Hooks>(
    x: &Affine,
    sigr: Scalar,
    sigs: Scalar,
    message: Scalar,
    context: &ECMultContext,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    if H::FE_DIVIDE_IS_CHEAP {
        if let Some(witness) = hooks.recovery_witness(x, &sigr, &sigs, &message) {
            let key = super::recover_witnessed::verify_witnessed(
                x, &sigr, &sigs, &message, &witness, context, hooks,
            );
            return Ok(key.expect("the witness of the recovery is wrong"));
        }
    }
    compute_from_point(x, sigr, sigs, message, context, hooks)
}

/// `(s / r) x - (message / r) g` for the point `x` of the signature, computed
#[inline(always)]
pub(super) fn compute_from_point<H: super::hooks::Secp256k1Hooks>(
    x: &Affine,
    mut sigr: Scalar,
    mut sigs: Scalar,
    message: Scalar,
    context: &ECMultContext,
    hooks: &mut H,
) -> Result<Affine, Secp256k1Err> {
    hooks.scalar_invert_and_assign(&mut sigr);
    sigs *= sigr;

    sigr *= message;
    sigr.negate_in_place();

    let mut pk = if H::FE_DIVIDE_IS_CHEAP {
        super::recover_affine::ecmult_affine(x, &sigs, &sigr, context, hooks)
    } else {
        ecmult_with_hooks(&x.to_jacobian(), &sigs, &sigr, context, hooks)
            .to_affine_with_hooks(hooks)
    };
    pk.normalize_in_place();

    if pk.is_infinity() {
        return Err(Secp256k1Err::RecoveredInfinity);
    }

    Ok(pk)
}

/// Runs both flavours (with and without cheap inversions) and checks that they agree
#[cfg(all(test, feature = "secp256k1-static-context"))]
pub(super) fn ecmult(a: &Jacobian, na: &Scalar, ng: &Scalar, context: &ECMultContext) -> Jacobian {
    use super::hooks::{DefaultSecp256k1Hooks, Secp256k1Hooks};

    struct CheapInversionHooks;

    impl Secp256k1Hooks for CheapInversionHooks {
        const FE_INVERT_IS_CHEAP: bool = true;

        fn fe_sqrt_and_assign(&mut self, fe: &mut FieldElement) -> bool {
            DefaultSecp256k1Hooks.fe_sqrt_and_assign(fe)
        }

        fn fe_invert_and_assign(&mut self, fe: &mut FieldElement) {
            DefaultSecp256k1Hooks.fe_invert_and_assign(fe)
        }

        fn scalar_invert_and_assign(&mut self, scalar: &mut Scalar) {
            DefaultSecp256k1Hooks.scalar_invert_and_assign(scalar)
        }
    }

    let ret = ecmult_with_hooks(a, na, ng, context, &mut DefaultSecp256k1Hooks);
    let with_inversions = ecmult_with_hooks(a, na, ng, context, &mut CheapInversionHooks);
    assert_eq!(ret.to_affine(), with_inversions.to_affine());

    ret
}

/// Compute na*a+ng*g where g is the generator.
fn ecmult_with_hooks<H: super::hooks::Secp256k1Hooks>(
    a: &Jacobian,
    na: &Scalar,
    ng: &Scalar,
    context: &ECMultContext,
    hooks: &mut H,
) -> Jacobian {
    #[cfg(all(feature = "secp256k1-shamir-msm", bigint_delegation))]
    {
        let _ = context;
        super::recover_shamir::ecmult(a, na, ng, hooks)
    }

    #[cfg(not(all(feature = "secp256k1-shamir-msm", bigint_delegation)))]
    ecmult_wnaf(a, na, ng, context, hooks)
}

/// Algorithm adapted from https://github.com/bitcoin-core/secp256k1/blob/master/src/ecmult_impl.h#L237
#[cfg_attr(
    all(feature = "secp256k1-shamir-msm", bigint_delegation),
    allow(dead_code)
)]
fn ecmult_wnaf<H: super::hooks::Secp256k1Hooks>(
    a: &Jacobian,
    na: &Scalar,
    ng: &Scalar,
    context: &ECMultContext,
    hooks: &mut H,
) -> Jacobian {
    // `z` is the denominator shared by the table of the multiples of `a`: those are handled as
    // affine points, and it is applied to the result at the end. The generator's tables have to
    // be brought to the same denominator on every use then. If inversion is cheap, the table
    // is made affine instead and `z` stays 1.
    let mut z = FieldElement::ONE;

    // The odd multiples of `a`, and `beta * x` of each: written only when `a` contributes,
    // and read only at a non-zero digit of `na`, which implies that
    let mut prea: [MaybeUninit<Affine>; ECMULT_TABLE_SIZE_A] =
        [const { MaybeUninit::uninit() }; ECMULT_TABLE_SIZE_A];
    let mut aux: [FieldElement; ECMULT_TABLE_SIZE_A] = [FieldElement::ZERO; ECMULT_TABLE_SIZE_A];

    // The digits are zero above the bits of their scalars, so a digit is looked at only for
    // being non-zero
    let mut wnaf_na_1 = [0 as WnafDigit; WNAF_BITS];
    let mut wnaf_na_lam = [0 as WnafDigit; WNAF_BITS];

    let mut wnaf_ng_1 = [0 as WnafDigit; WNAF_BITS];
    let mut wnaf_ng_128 = [0 as WnafDigit; WNAF_BITS];

    let mut bits = 0;

    let prea: &[Affine; ECMULT_TABLE_SIZE_A] = if !na.is_zero() && !a.is_infinity() {
        // split na into 129 bit scalars
        // where na_1 + na_lam * lambda = na

        // NOTE: this action moves integer representation to the normal form
        let (na_1, na_lam) = na.decompose();

        // build wnaf representation
        let bits_na_1 = wnaf(&mut wnaf_na_1, &na_1, WINDOW_A);
        let bits_na_lam = wnaf(&mut wnaf_na_lam, &na_lam, WINDOW_A);

        debug_assert!(bits_na_1 <= WNAF_BITS as i32);
        debug_assert!(bits_na_lam <= WNAF_BITS as i32);

        bits = bits_na_1.max(bits_na_lam);

        // Calculate odd multiples of a.
        // All multiples are brought to the same `z` "denominator".
        // Due to secp256k1 we can pretend the z coordinate is 1 and use affine addition formulas,
        // and correct the result at the end
        odd_multiples_table_windowa(&mut prea, &mut aux, &mut z, a);
        // SAFETY: `odd_multiples_table_windowa` wrote every entry
        let prea: &mut [Affine; ECMULT_TABLE_SIZE_A] =
            unsafe { &mut *(&mut prea as *mut [MaybeUninit<Affine>; ECMULT_TABLE_SIZE_A]).cast() };
        if H::FE_INVERT_IS_CHEAP {
            table_set_affine_windowa(prea, &aux, &z, hooks);
            z = FieldElement::ONE;
        } else {
            table_set_globalz_windowa(prea, &aux);
        }

        for i in 0..ECMULT_TABLE_SIZE_A {
            aux[i] = FieldElement::BETA;
            aux[i] *= &prea[i].x;
        }
        prea
    } else {
        // never read: every digit of `na` is zero
        // SAFETY: as above
        unsafe { &*(&prea as *const [MaybeUninit<Affine>; ECMULT_TABLE_SIZE_A]).cast() }
    };

    if !ng.is_zero() {
        // TODO: use u128 instead

        // split ng into ~128 bit scalars.
        // NOTE: it's NOT endomorphism decomposition, so it's 128 bits exact decomposition
        // where ng_1 + ng_128*2^128 = ng
        let (ng_1, ng_128) = ng.decompose_128(); // NOTE: must return normal form

        // build wnaf representation
        let bits_ng_1 = wnaf(&mut wnaf_ng_1, &ng_1, WINDOW_G);
        let bits_ng_128 = wnaf(&mut wnaf_ng_128, &ng_128, WINDOW_G);

        bits = bits.max(bits_ng_1).max(bits_ng_128);
    }

    let mut r = Jacobian::INFINITY;

    for i in (0..bits as usize).rev() {
        r.double_in_place(None);

        let n = wnaf_na_1[i];
        if n != 0 {
            let (idx, negate) = table_index(n, WINDOW_A);
            r.add_affine_in_place(&prea[idx].x, &prea[idx].y, negate, None);
        }

        let n = wnaf_na_lam[i];
        if n != 0 {
            let (idx, negate) = table_index(n, WINDOW_A);
            r.add_affine_in_place(&aux[idx], &prea[idx].y, negate, None);
        }

        let n = wnaf_ng_1[i];
        if n != 0 {
            let (idx, negate) = table_index(n, WINDOW_G);
            add_from_table(
                &mut r,
                &context.pre_g[idx],
                negate,
                &z,
                H::FE_INVERT_IS_CHEAP,
            );
        }

        let n = wnaf_ng_128[i];
        if n != 0 {
            let (idx, negate) = table_index(n, WINDOW_G);
            add_from_table(
                &mut r,
                &context.pre_g_128[idx],
                negate,
                &z,
                H::FE_INVERT_IS_CHEAP,
            );
        }
    }

    if !H::FE_INVERT_IS_CHEAP && !r.is_infinity() {
        r.z *= &z
    }

    r
}

/// A digit of a wNAF representation: `|digit| < 2^(w - 1)` for the windows in use
pub(super) type WnafDigit = i16;
const _: () = assert!(WINDOW_A <= 16 && WINDOW_G <= 16);

/// `r += (x, y)` or `r -= (x, y)` for the stored generator multiple, an affine point if `affine`,
/// otherwise a point with the denominator `1 / z`
#[inline(always)]
fn add_from_table(
    r: &mut Jacobian,
    stored: &super::points::AffineStorage,
    negate: bool,
    z: &FieldElement,
    affine: bool,
) {
    let add = |r: &mut Jacobian, x: &FieldElement, y: &FieldElement| {
        if affine {
            r.add_affine_in_place(x, y, negate, None);
        } else {
            r.add_affine_zinv_in_place(x, y, negate, z);
        }
    };
    cfg_select! {
        // the table is read in place where the stored form is the element
        secp256k1_weak_field => {
            let (x, y) = stored.coordinates();
            add(r, x, y);
        }
        _ => {
            let g = stored.to_affine();
            add(r, &g.x, &g.y);
        }
    }
}

/// Fill `pre_a` with odd multiples of a.
/// Although pre_a is an array of affine points, it actually represents elements in jacobian coordinates
/// with their z coordinate omitted. The omitted z-coordinate can be recovered with `zr` and `z`.
/// Using `b.z` to denote the omitted z-coordinate of b:
/// - `pre_a[n-1].z = z`
/// - `pre_a[i-1].z = pre_a[i].z / zr[i]` for `n > i > 0`
///
/// Lastly, `zr[0]` is set so that `a.z = pre_a[0].z / zr[0]`
/// Based on https://github.com/bitcoin-core/secp256k1/blob/master/src/ecmult_impl.h#L73
fn odd_multiples_table_windowa(
    pre_a: &mut [MaybeUninit<Affine>; ECMULT_TABLE_SIZE_A],
    zr: &mut [FieldElement; ECMULT_TABLE_SIZE_A],
    z: &mut FieldElement,
    a: &Jacobian,
) {
    debug_assert!(!a.is_infinity());

    let mut d = *a;
    d.double_in_place(None);

    // we perform additions using an isomorphic curve Y^2 = X^3 + 7*C^6 where  C := d.z
    // The isomorphism, phi, is given by (x,y) -> (x*C^2, y*C^3).
    // In Jacobian coordinates, phi is given by (x, y, z) -> (x*C^2, y*C^3, z) = (x, y, z/C)
    // So
    //      d_ge = phi(d) = (d.x, d.y, 1)
    //      ai = phi(a) = (a.x*C^2, a.y*C^3, a.z)
    // This lets us use the faster add_ge_var

    let first = pre_a[0].write(Affine::DEFAULT);
    first.set_gej_zinv(a, &d.z);

    let mut ai = Jacobian {
        x: first.x,
        y: first.y,
        z: a.z,
    };

    // pre_a[0] is the point (a.x*C^2, a.y*C^3, a.z*C) which is equivalent to a.
    // Set zr[0] to C, which is the ratio between the omitted z(pre_a[0]) value and a.z.
    zr[0] = d.z;

    for i in 1..ECMULT_TABLE_SIZE_A {
        // `d` as the affine point `(d.x, d.y)` of the isomorphic curve, read in place
        ai.add_affine_in_place(&d.x, &d.y, false, Some(&mut zr[i]));
        pre_a[i].write(Affine {
            x: ai.x,
            y: ai.y,
            infinity: false,
        });
    }

    // Multiply the last z-coordinate by C to undo the isomorphism.
    // Since the z-coordinates of the pre_a values are implied by the zr array of z-coordinate ratios,
    // undoing the isomorphism here undoes the isomorphism for all pre_a values.
    *z = ai.z;
    *z *= &d.z;
}

fn table_set_globalz_windowa(
    pre_a: &mut [Affine; ECMULT_TABLE_SIZE_A],
    zr: &[FieldElement; ECMULT_TABLE_SIZE_A],
) {
    let mut i = ECMULT_TABLE_SIZE_A - 1;

    pre_a[i].y.normalize_in_place();

    let mut zs = zr[i];

    i -= 1;

    let mut ai = pre_a[i];
    pre_a[i].set_ge_zinv(&ai, &zs);

    while i > 0 {
        zs *= &zr[i];
        i -= 1;

        ai = pre_a[i];
        pre_a[i].set_ge_zinv(&ai, &zs);
    }
}

/// Makes the table produced by `odd_multiples_table_windowa` affine by a single inversion:
/// `pre_a[n-1].z = z`, and `1 / pre_a[i-1].z = zr[i] / pre_a[i].z`
fn table_set_affine_windowa<H: super::hooks::Secp256k1Hooks>(
    pre_a: &mut [Affine; ECMULT_TABLE_SIZE_A],
    zr: &[FieldElement; ECMULT_TABLE_SIZE_A],
    z: &FieldElement,
    hooks: &mut H,
) {
    let mut zinv = *z;
    hooks.fe_invert_and_assign(&mut zinv);

    let mut i = ECMULT_TABLE_SIZE_A - 1;
    loop {
        let ai = pre_a[i];
        pre_a[i].set_ge_zinv(&ai, &zinv);
        if i == 0 {
            break;
        }

        zinv *= &zr[i];
        i -= 1;
    }
}

/// Convert a scalar to a wnaf representation,
/// i.e. `a=sum(2^i * wnaf[i])`, with te following guarantees:
///     - each `wnaf[i]` is either 0, or an odd integer between `-(1<<(w-1) - 1)` and `1<<(w-1) - 1`
///     - two non-zero entries are separated by at least `w-1` zeros
///     - the number of set values in wnaf is returned
///
/// NOTE: the function assumes that `wnaf` is zeroed
pub(super) fn wnaf(wnaf: &mut [WnafDigit], s: &Scalar, w: usize) -> i32 {
    debug_assert!(wnaf.len() <= 224);
    debug_assert!((2..=16).contains(&w));
    debug_assert!(wnaf.iter().all(|&x| x == 0));

    let mut s = *s;

    let mut last_set_bit: i32 = -1;
    let mut bit = 0;
    let mut sign = 1;
    let mut carry = 0;

    if s.bits(255, 1) > 0 {
        // Negation is the same in any form
        s.negate_in_place();
        sign = -1;
    }
    // the scalar as 32-bit words: a bit test is then one shift on this target
    let limbs = s.limbs();
    let words: [u32; 8] = core::array::from_fn(|i| (limbs[i / 2] >> (32 * (i % 2))) as u32);

    while bit < wnaf.len() {
        if ((words[bit >> 5] >> (bit & 31)) & 1) as i32 == carry {
            bit += 1;
            continue;
        }

        let mut now = w;
        if now > wnaf.len() - bit {
            now = wnaf.len() - bit;
        }

        // the `now <= 16` bits from `bit` on, which may straddle two words
        let pair = words[bit >> 5] as u64 | ((words[(bit >> 5) + 1] as u64) << 32);
        let mut word = (((pair >> (bit & 31)) as u32) & ((1 << now) - 1)) as i32 + carry;

        carry = (word >> (w - 1)) & 1;
        word -= carry << w;

        wnaf[bit] = (sign * word) as WnafDigit;
        last_set_bit = bit as i32;

        bit += now;
    }
    debug_assert_eq!(carry, 0);
    debug_assert!({
        let mut t = true;
        while bit < 256 {
            t = t && (s.bits(bit, 1) == 0);
            bit += 1;
        }
        t
    });

    last_set_bit + 1
}

/// Position of the odd multiple `|n|` in the table, and whether it has to be negated
#[inline(always)]
pub(super) fn table_index(n: WnafDigit, w: usize) -> (usize, bool) {
    let n = n as i32;
    debug_assert!(table_verify(n, w));

    if n > 0 {
        ((n - 1) as usize / 2, false)
    } else {
        ((-n - 1) as usize / 2, true)
    }
}

fn table_verify(n: i32, w: usize) -> bool {
    (2..=31).contains(&w) && ((n & 1) == 1) && (n >= -((1 << (w - 1)) - 1)) && (n < (1 << (w - 1)))
}

/// Verify prehashed ECDSA with the arithmetic and `hooks` of recovery (hinted and checked with
/// `Secp256k1HooksWithOracle`). The public key is canonical uncompressed `x || y`.
#[cfg(feature = "secp256k1-static-context")]
pub fn verify_prehash_with_hooks<H: super::hooks::Secp256k1Hooks>(
    digest: &[u8; 32],
    signature: &[u8; 64],
    public_key: &[u8; 64],
    hooks: &mut H,
) -> Option<bool> {
    use super::context::ECRECOVER_CONTEXT;
    let r = Scalar::from_be_bytes_checked(signature[..32].try_into().unwrap())?;
    let mut s = Scalar::from_be_bytes_checked(signature[32..].try_into().unwrap())?;
    if r.is_zero() || s.is_zero() {
        return None;
    }
    let q = Affine::from_coordinates(public_key)?;
    let z = Scalar::from_be_bytes_reduced(digest);
    hooks.scalar_invert_and_assign(&mut s);
    let mut u = z;
    u *= s;
    let mut v = r;
    v *= s;
    let mut sum = if H::FE_DIVIDE_IS_CHEAP {
        super::recover_affine::ecmult_affine(&q, &v, &u, &ECRECOVER_CONTEXT, hooks)
    } else {
        ecmult_with_hooks(&q.to_jacobian(), &v, &u, &ECRECOVER_CONTEXT, hooks)
            .to_affine_with_hooks(hooks)
    };
    if sum.is_infinity() {
        return Some(false);
    }
    sum.normalize_in_place();
    let mut x = [0; 32];
    let mut y = [0; 32];
    sum.write_coordinates(&mut x, &mut y);
    Some(Scalar::from_be_bytes_reduced(&x).to_repr() == r.to_repr())
}

// The tests run the recovery on the static context
#[cfg(all(test, feature = "secp256k1-static-context"))]
mod tests {
    #![allow(non_snake_case)]

    use super::ecmult;
    use crate::secp256k1::scalars::Scalar;
    use crate::secp256k1::{context::ECRECOVER_CONTEXT, test_vectors::MUL_TEST_VECTORS};
    use crate::secp256k1::{
        field::FieldElement,
        points::{Affine, Jacobian},
    };

    use proptest::{prop_assert_eq, proptest};

    #[test]
    fn ecmult_0I_0G() {
        assert_eq!(ECRECOVER_CONTEXT.pre_g[0].to_affine(), Affine::GENERATOR);

        // 0*infinity + 0*G = 0
        let res = ecmult(
            &Jacobian::INFINITY,
            &Scalar::ZERO,
            &Scalar::ZERO,
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert!(res.is_infinity());
    }

    #[test]
    fn ecmult_0I_1G() {
        // 0*infinity + 1*G = G
        let mut res = ecmult(
            &Jacobian::INFINITY,
            &Scalar::ZERO,
            &Scalar::ONE,
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        res.normalize_in_place();

        assert_eq!(res, Affine::GENERATOR);
    }

    #[test]
    fn ecmult_0I_3G() {
        // 0*infinity + 3*G = 3*G
        let res = ecmult(
            &Jacobian::INFINITY,
            &Scalar::ZERO,
            &Scalar::from_u128(3),
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert_eq!(res, ECRECOVER_CONTEXT.pre_g[1].to_affine())
    }

    #[test]
    fn ecmult_0I_5G() {
        let res = ecmult(
            &Jacobian::INFINITY,
            &Scalar::ZERO,
            &Scalar::from_u128(5),
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert_eq!(res, ECRECOVER_CONTEXT.pre_g[2].to_affine());
    }

    #[test]
    fn ecmult_0I_8G() {
        // t = 5G + 3G
        let mut t = ECRECOVER_CONTEXT.pre_g[2].to_affine().to_jacobian();
        t.add_ge_in_place(ECRECOVER_CONTEXT.pre_g[1].to_affine(), None);

        let t = t.to_affine();

        // 0*infinity + 8*G = 8*G
        let res = ecmult(
            &Jacobian::INFINITY,
            &Scalar::ZERO,
            &Scalar::from_u128(8),
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert_eq!(res, t);
    }

    #[test]
    fn ecmult_1G_0G() {
        let res = ecmult(
            &Affine::GENERATOR.to_jacobian(),
            &Scalar::ONE,
            &Scalar::ZERO,
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert_eq!(res, Affine::GENERATOR);
    }

    #[test]
    fn ecmult_1G_1G() {
        let res = ecmult(
            &Affine::GENERATOR.to_jacobian(),
            &Scalar::ONE,
            &Scalar::ONE,
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        let mut expected = Affine::GENERATOR.to_jacobian();
        expected.double_in_place(None);

        assert_eq!(res, expected.to_affine())
    }

    #[test]
    fn ecmult_1G_2G() {
        let res = ecmult(
            &Affine::GENERATOR.to_jacobian(),
            &Scalar::ONE,
            &Scalar::from_u128(2),
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        assert_eq!(res, ECRECOVER_CONTEXT.pre_g[1].to_affine());
    }

    #[test]
    fn ecmult_2G_1G() {
        let mut res = ecmult(
            &Affine::GENERATOR.to_jacobian(),
            &Scalar::from_u128(2),
            &Scalar::ONE,
            &ECRECOVER_CONTEXT,
        )
        .to_affine();

        res.normalize_in_place();

        assert_eq!(res, ECRECOVER_CONTEXT.pre_g[1].to_affine());
    }

    #[test]
    fn compare_ecmult() {
        proptest!(|(k: Scalar)| {
            let res1 = ecmult(
                &Jacobian::INFINITY,
                &Scalar::ZERO,
                &k,
                &ECRECOVER_CONTEXT
            ).to_affine();

            let res2 = ecmult(
                &Affine::GENERATOR.to_jacobian(),
                &k,
                &Scalar::ZERO,
                &ECRECOVER_CONTEXT
            ).to_affine();

            prop_assert_eq!(res1, res2);
        })
    }

    #[test]
    fn test_generator_multipules() {
        for (k, x, y) in MUL_TEST_VECTORS {
            let k = Scalar::from_repr((*k).into());

            let computed_ctx =
                ecmult(&Jacobian::INFINITY, &Scalar::ZERO, &k, &ECRECOVER_CONTEXT).to_affine();

            let computed = ecmult(
                &Affine::GENERATOR.to_jacobian(),
                &k,
                &Scalar::ZERO,
                &ECRECOVER_CONTEXT,
            )
            .to_affine();

            let expected = Affine {
                x: FieldElement::from_bytes_unchecked(x),
                y: FieldElement::from_bytes_unchecked(y),
                infinity: false,
            };

            assert_eq!(computed_ctx, computed);
            assert_eq!(computed_ctx, expected);
        }
    }

    #[test]
    fn test_regressions() {
        // recover point at infinity
        assert_eq!(
            recover_from_digest(
                [
                    107, 141, 44, 129, 177, 27, 45, 105, 149, 40, 221, 228, 136, 219, 223, 47, 148,
                    41, 61, 13, 51, 195, 46, 52, 127, 37, 95, 164, 166, 193, 240, 169
                ],
                [
                    121, 190, 102, 126, 249, 220, 187, 172, 85, 160, 98, 149, 206, 135, 11, 7, 2,
                    155, 252, 219, 45, 206, 40, 217, 89, 242, 129, 91, 22, 248, 23, 152
                ],
                [
                    107, 141, 44, 129, 177, 27, 45, 105, 149, 40, 221, 228, 136, 219, 223, 47, 148,
                    41, 61, 13, 51, 195, 46, 52, 127, 37, 95, 164, 166, 193, 240, 169
                ],
                0
            )
            .unwrap_err(),
            super::Secp256k1Err::RecoveredInfinity
        );

        // geth
        assert_eq!(
            recover_from_digest(
                [
                    56, 209, 138, 203, 103, 210, 92, 139, 185, 148, 39, 100, 182, 47, 24, 225, 112,
                    84, 246, 106, 129, 123, 212, 41, 84, 35, 173, 249, 237, 152, 135, 62
                ],
                [
                    56, 209, 138, 203, 103, 210, 92, 139, 185, 148, 39, 100, 182, 47, 24, 225, 112,
                    84, 246, 106, 129, 123, 212, 41, 84, 35, 173, 249, 237, 152, 135, 62
                ],
                [
                    120, 157, 29, 212, 35, 210, 95, 7, 114, 210, 116, 141, 96, 247, 228, 184, 27,
                    177, 77, 8, 110, 186, 142, 142, 142, 251, 109, 207, 248, 164, 174, 2
                ],
                0
            ),
            Ok(Affine {
                x: FieldElement::from_bytes_unchecked(&[
                    134, 18, 84, 164, 207, 141, 253, 45, 96, 226, 163, 62, 49, 67, 234, 198, 40,
                    88, 134, 240, 174, 217, 23, 17, 171, 126, 44, 1, 63, 38, 92, 85
                ]),
                y: FieldElement::from_bytes_unchecked(&[
                    253, 69, 102, 103, 243, 176, 134, 87, 121, 95, 230, 117, 75, 111, 188, 17, 24,
                    103, 20, 196, 228, 244, 141, 91, 133, 104, 0, 227, 232, 28, 48, 200
                ]),
                infinity: false
            })
        )
    }

    fn recover_from_digest(
        digest: [u8; 32],
        r: [u8; 32],
        s: [u8; 32],
        rec_id: u8,
    ) -> Result<Affine, super::Secp256k1Err> {
        use k256::ecdsa::{RecoveryId, Signature};
        use {
            k256::elliptic_curve::ops::Reduce,
            k256::{ecdsa::hazmat::bits2field, Scalar},
        };

        let signature = Signature::from_scalars(r, s).unwrap();
        let recovery_id = RecoveryId::try_from(rec_id).unwrap();

        let message = <Scalar as Reduce<k256::U256>>::reduce_bytes(
            &bits2field::<k256::Secp256k1>(&digest).unwrap(),
        );

        super::recover(&message, &signature, &recovery_id)
    }

    #[test]
    fn recover_with_default_hooks_matches_recover() {
        use crate::secp256k1::hooks::DefaultSecp256k1Hooks;
        use k256::ecdsa::{RecoveryId, Signature};
        use {
            k256::elliptic_curve::ops::Reduce,
            k256::{ecdsa::hazmat::bits2field, Scalar},
        };

        let digest = [
            56, 209, 138, 203, 103, 210, 92, 139, 185, 148, 39, 100, 182, 47, 24, 225, 112, 84,
            246, 106, 129, 123, 212, 41, 84, 35, 173, 249, 237, 152, 135, 62,
        ];
        let r = digest;
        let s = [
            120, 157, 29, 212, 35, 210, 95, 7, 114, 210, 116, 141, 96, 247, 228, 184, 27, 177, 77,
            8, 110, 186, 142, 142, 142, 251, 109, 207, 248, 164, 174, 2,
        ];

        let signature = Signature::from_scalars(r, s).unwrap();
        let recovery_id = RecoveryId::try_from(0u8).unwrap();
        let message = <Scalar as Reduce<k256::U256>>::reduce_bytes(
            &bits2field::<k256::Secp256k1>(&digest).unwrap(),
        );

        let without_hooks = super::recover(&message, &signature, &recovery_id).unwrap();
        let with_hooks = super::recover_with_hooks(
            &message,
            &signature,
            &recovery_id,
            &mut DefaultSecp256k1Hooks,
        )
        .unwrap();

        assert_eq!(without_hooks, with_hooks);
    }

    /// The recovery from bytes is the recovery through the types of `k256`, which also tells
    /// the inputs to reject: for any bytes, for `r` and `s` at the bounds of their range, and
    /// for signatures that recover a key
    #[test]
    fn recover_from_bytes_matches_recover() {
        use crate::secp256k1::hooks::DefaultSecp256k1Hooks;
        use k256::ecdsa::{RecoveryId, Signature, SigningKey};
        use k256::elliptic_curve::ops::Reduce;

        fn check(digest: [u8; 32], r: [u8; 32], s: [u8; 32], y_is_odd: bool) -> bool {
            let expected = Signature::from_scalars(r, s).ok().and_then(|signature| {
                let message = <k256::Scalar as Reduce<k256::U256>>::reduce_bytes(&digest.into());
                super::recover(&message, &signature, &RecoveryId::new(y_is_odd, false)).ok()
            });
            let recovered = super::recover_from_bytes_with_hooks(
                &digest,
                &r,
                &s,
                y_is_odd,
                &mut DefaultSecp256k1Hooks,
            )
            .ok();
            assert_eq!(recovered, expected);
            if let Some(point) = recovered {
                let (mut x, mut y) = ([0u8; 32], [0u8; 32]);
                point.write_coordinates(&mut x, &mut y);
                let encoded = point.to_encoded_point(false);
                assert_eq!(&encoded.as_bytes()[1..33], &x);
                assert_eq!(&encoded.as_bytes()[33..], &y);
            }
            recovered.is_some()
        }

        let order: [u8; 32] = k256::elliptic_curve::bigint::Encoding::to_be_bytes(
            &<k256::Secp256k1 as k256::elliptic_curve::Curve>::ORDER,
        );
        let mut below_order = order;
        below_order[31] -= 1;
        let mut above_order = order;
        above_order[31] += 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        let bounds = [[0; 32], one, below_order, order, above_order, [0xff; 32]];

        for r in bounds {
            for s in bounds {
                for digest in bounds {
                    for y_is_odd in [false, true] {
                        check(digest, r, s, y_is_odd);
                    }
                }
            }
        }

        proptest!(|(digest: [u8; 32], r: [u8; 32], s: [u8; 32], y_is_odd: bool, key: [u8; 32])| {
            check(digest, r, s, y_is_odd);

            if let Ok(key) = SigningKey::from_bytes(&key.into()) {
                let (signature, recovery_id) = key.sign_prehash_recoverable(&digest).unwrap();
                if !recovery_id.is_x_reduced() {
                    let (r, s) = signature.split_bytes();
                    assert!(check(digest, r.into(), s.into(), recovery_id.is_y_odd()));
                }
            }
        });
    }

    /// The recovery from bytes against a recovery written with the points and scalars of
    /// `k256`, for every recovery id: any bytes, signatures that recover a key, the ids out of
    /// range, and the points with `x` at or above the order, which are too rare to meet (one
    /// signature in about `2^127`) and are built here
    #[test]
    fn recover_from_bytes_matches_k256_arithmetic() {
        use k256::elliptic_curve::bigint::{CheckedAdd, Encoding};
        use k256::elliptic_curve::point::DecompressPoint;
        use k256::elliptic_curve::sec1::ToEncodedPoint;
        use k256::elliptic_curve::subtle::Choice;
        use k256::elliptic_curve::{ops::Reduce, Curve, PrimeField};
        use k256::{ecdsa::SigningKey, AffinePoint, ProjectivePoint, Secp256k1, U256};

        fn reference(digest: [u8; 32], r: [u8; 32], s: [u8; 32], id: u8) -> Option<[u8; 64]> {
            if id > 3 {
                return None;
            }
            let sigr = Option::<k256::Scalar>::from(k256::Scalar::from_repr(r.into()))?;
            let sigs = Option::<k256::Scalar>::from(k256::Scalar::from_repr(s.into()))?;
            let r_inverse = Option::<k256::Scalar>::from(sigr.invert())?;
            if sigs == k256::Scalar::ZERO {
                return None;
            }
            let z = <k256::Scalar as Reduce<U256>>::reduce_bytes(&digest.into());
            let x = if id & 2 != 0 {
                let sum = U256::from_be_slice(&r).checked_add(&Secp256k1::ORDER);
                Option::<U256>::from(sum)?.to_be_bytes()
            } else {
                r
            };
            let point = AffinePoint::decompress(&x.into(), Choice::from(id & 1));
            let point = ProjectivePoint::from(Option::<AffinePoint>::from(point)?);
            let key = ((point * sigs - ProjectivePoint::GENERATOR * z) * r_inverse).to_affine();
            let encoded = key.to_encoded_point(false);
            // the point at infinity encodes in one byte
            encoded.as_bytes()[1..].try_into().ok()
        }

        fn check(digest: [u8; 32], r: [u8; 32], s: [u8; 32], id: u8) -> bool {
            let recovered = super::recover_from_bytes(&digest, &r, &s, id).map(|point| {
                let mut key = [0u8; 64];
                let ([x, y], []) = key.as_chunks_mut::<32>() else {
                    unreachable!("64 bytes are 2 chunks of 32")
                };
                point.write_coordinates(x, y);
                key
            });
            assert_eq!(
                recovered.as_ref().ok(),
                reference(digest, r, s, id).as_ref()
            );
            recovered.is_ok()
        }

        let scalar = |value: U256| -> [u8; 32] { value.to_be_bytes() };
        let order = Secp256k1::ORDER;
        let modulus =
            U256::from_be_hex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F");
        let digest = [0x5a; 32];
        let s = [0x17; 32];

        // `x = order + k` for small `k`: about half of them are on the curve, and `r = k`
        let mut on_curve = 0;
        for k in 1u64..40 {
            let r = scalar(U256::from_u64(k));
            let x = scalar(order.wrapping_add(&U256::from_u64(k)));
            let is_on_curve =
                bool::from(AffinePoint::decompress(&x.into(), Choice::from(0)).is_some());
            for id in [2, 3] {
                assert_eq!(check(digest, r, s, id), is_on_curve);
            }
            on_curve += usize::from(is_on_curve);
        }
        assert!(on_curve > 8);

        // `r + order` is the modulus of the base field or above it, and then above `2^256`
        let gap = modulus.wrapping_sub(&order);
        for (r, error) in [
            (gap.wrapping_sub(&U256::ONE), None),
            (gap, Some(super::Secp256k1Err::InvalidParams)),
            (
                gap.wrapping_add(&U256::ONE),
                Some(super::Secp256k1Err::InvalidParams),
            ),
            (
                U256::MAX.wrapping_sub(&order),
                Some(super::Secp256k1Err::InvalidParams),
            ),
            (
                U256::MAX.wrapping_sub(&order).wrapping_add(&U256::ONE),
                Some(super::Secp256k1Err::OperationOverflow),
            ),
            (
                order.wrapping_sub(&U256::ONE),
                Some(super::Secp256k1Err::OperationOverflow),
            ),
        ] {
            for id in [2, 3] {
                let result = super::recover_from_bytes(&digest, &scalar(r), &s, id);
                check(digest, scalar(r), s, id);
                if let Some(error) = &error {
                    assert_eq!(result.as_ref().err(), Some(error));
                }
            }
        }

        // the ids out of range
        let one = scalar(U256::ONE);
        for id in [4, 5, 0x80, 0xff] {
            assert_eq!(
                super::recover_from_bytes(&digest, &one, &s, id),
                Err(super::Secp256k1Err::InvalidParams)
            );
        }

        proptest!(|(digest: [u8; 32], r: [u8; 32], s: [u8; 32], id in 0u8..6, key: [u8; 32])| {
            check(digest, r, s, id);

            if let Ok(key) = SigningKey::from_bytes(&key.into()) {
                let (signature, recovery_id) = key.sign_prehash_recoverable(&digest).unwrap();
                let (r, s) = signature.split_bytes();
                assert!(check(digest, r.into(), s.into(), recovery_id.to_byte()));
                // and the signer's key is the one recovered
                let recovered =
                    super::recover_from_bytes(&digest, &r.into(), &s.into(), recovery_id.to_byte())
                        .unwrap();
                let expected = key.verifying_key().to_encoded_point(false);
                assert_eq!(recovered.to_encoded_point(false).as_bytes(), expected.as_bytes());
            }
        });
    }

    #[test]
    fn add_order_is_the_sum() {
        use k256::elliptic_curve::bigint::{CheckedAdd, Encoding};
        use k256::elliptic_curve::Curve;
        use k256::{Secp256k1, U256};

        assert_eq!(super::ORDER_BYTES, Secp256k1::ORDER.to_be_bytes());
        proptest!(|(value: [u8; 32], small: u128)| {
            for value in [value, U256::from_u128(small).to_be_bytes()] {
                let sum = U256::from_be_slice(&value).checked_add(&Secp256k1::ORDER);
                let expected = Option::<U256>::from(sum).map(|sum| sum.to_be_bytes());
                prop_assert_eq!(super::add_order(&value), expected);
            }
        });
    }
}
