//! Private proof that a guarantee claim is positive and is the exact
//! minimum of the guarantee limit and the remaining assessed debt.
use aethel_types::Commitment;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use merlin::Transcript;
use serde::{Deserialize, Serialize};
use zkfmi_zk::{
    pedersen::Pedersen,
    sigma::{prove_product, verify_product, ProductProof},
};

use super::{prove_amount, verify_amount, AmountPurpose};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimLimitProof {
    /// Range proof for claim - 1, establishing a strictly positive claim.
    pub claim_positive_proof: Vec<u8>,
    /// Range proof establishing that the unused guarantee limit is nonnegative.
    pub unused_limit_proof: Vec<u8>,
    /// Canonical encoding of the product sigma proof.
    pub product_proof: Vec<u8>,
}

/// Openings needed by the prover. These values must remain local to the prover.
#[derive(Clone, Debug)]
pub struct ClaimLimitWitness {
    pub claim: u64,
    pub claim_blinding: Scalar,
    pub unused_limit: u64,
    pub unused_limit_blinding: Scalar,
    /// Sum of individually range-proven per-installment remainders; may exceed u64.
    pub remaining: u128,
    pub remaining_blinding: Scalar,
}

fn point(bytes: Commitment) -> Result<RistrettoPoint, String> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or_else(|| "invalid claim-limit commitment".into())
}

fn product_transcript(statement: Commitment, event: Commitment) -> Transcript {
    let mut transcript = Transcript::new(b"AETHEL:CLAIM-LIMIT-PRODUCT:v1");
    transcript.append_message(b"claim-statement", &statement);
    transcript.append_message(b"default-event", &event);
    transcript
}

fn encode_product(p: &ProductProof) -> Vec<u8> {
    let mut out = Vec::with_capacity(160);
    out.extend_from_slice(p.t_factor.compress().as_bytes());
    out.extend_from_slice(p.t_product.compress().as_bytes());
    out.extend_from_slice(&p.z_b.to_bytes());
    out.extend_from_slice(&p.z_rb.to_bytes());
    out.extend_from_slice(&p.z_s.to_bytes());
    out
}

fn decode_product(bytes: &[u8]) -> Result<ProductProof, String> {
    if bytes.len() != 160 {
        return Err("invalid claim-limit product proof length".into());
    }
    let decode_point = |slice: &[u8]| -> Result<RistrettoPoint, String> {
        let mut b = [0u8; 32];
        b.copy_from_slice(slice);
        CompressedRistretto(b)
            .decompress()
            .ok_or_else(|| "invalid claim-limit proof point".into())
    };
    let decode_scalar = |slice: &[u8]| -> Result<Scalar, String> {
        let mut b = [0u8; 32];
        b.copy_from_slice(slice);
        Option::<Scalar>::from(Scalar::from_canonical_bytes(b))
            .ok_or_else(|| "noncanonical claim-limit proof scalar".into())
    };
    Ok(ProductProof {
        t_factor: decode_point(&bytes[0..32])?,
        t_product: decode_point(&bytes[32..64])?,
        z_b: decode_scalar(&bytes[64..96])?,
        z_rb: decode_scalar(&bytes[96..128])?,
        z_s: decode_scalar(&bytes[128..160])?,
    })
}

pub fn prove_claim_limit(
    statement: Commitment,
    event: Commitment,
    claim_commitment: Commitment,
    total_limit_commitment: Commitment,
    unused_limit_commitment: Commitment,
    remaining_commitment: Commitment,
    witness: ClaimLimitWitness,
) -> Result<ClaimLimitProof, String> {
    if witness.claim == 0 {
        return Err("guarantee claim must be positive".into());
    }
    let key = Pedersen::new(b"qomm:defmi:v1");
    let claim_point = point(claim_commitment)?;
    let total_limit_point = point(total_limit_commitment)?;
    let unused_point = point(unused_limit_commitment)?;
    let remaining_point = point(remaining_commitment)?;
    if key.commit_u64(witness.claim, &witness.claim_blinding) != claim_point
        || key.commit_u64(witness.unused_limit, &witness.unused_limit_blinding) != unused_point
        || key.commit(
            &Scalar::from(witness.remaining),
            &witness.remaining_blinding,
        ) != remaining_point
    {
        return Err("claim-limit witness does not open the supplied commitments".into());
    }
    if claim_point + unused_point != total_limit_point {
        return Err("claim and unused coverage do not sum to the guarantee limit".into());
    }
    let positive = AmountPurpose::ClaimPositive { statement, event };
    let unused = AmountPurpose::ClaimUnusedLimit { statement, event };
    let positive_commitment = (claim_point - key.g).compress().to_bytes();
    let claim_positive_proof = prove_amount(positive, witness.claim - 1, witness.claim_blinding)?;
    verify_amount(positive, positive_commitment, &claim_positive_proof)?;
    let unused_limit_proof =
        prove_amount(unused, witness.unused_limit, witness.unused_limit_blinding)?;
    verify_amount(unused, unused_limit_commitment, &unused_limit_proof)?;
    let product = prove_product(
        &key,
        &mut product_transcript(statement, event),
        &unused_point,
        &Scalar::from(witness.unused_limit),
        &witness.unused_limit_blinding,
        &Scalar::from(witness.remaining),
        &witness.remaining_blinding,
        &Scalar::ZERO,
        &mut rand_core::OsRng,
    );
    if !verify_product(
        &key,
        &mut product_transcript(statement, event),
        &unused_point,
        &remaining_point,
        &RistrettoPoint::identity(),
        &product,
    ) {
        return Err("claim-limit product proof construction failed".into());
    }
    Ok(ClaimLimitProof {
        claim_positive_proof,
        unused_limit_proof,
        product_proof: encode_product(&product),
    })
}

pub fn verify_claim_limit(
    statement: Commitment,
    event: Commitment,
    claim_commitment: Commitment,
    total_limit_commitment: Commitment,
    unused_limit_commitment: Commitment,
    remaining_commitment: Commitment,
    proof: &ClaimLimitProof,
) -> Result<(), String> {
    let key = Pedersen::new(b"qomm:defmi:v1");
    let claim = point(claim_commitment)?;
    let total_limit = point(total_limit_commitment)?;
    let unused = point(unused_limit_commitment)?;
    let remaining = point(remaining_commitment)?;
    let positive_commitment = (claim - key.g).compress().to_bytes();
    if claim + unused != total_limit {
        return Err("claim and unused coverage do not sum to the guarantee limit".into());
    }
    verify_amount(
        AmountPurpose::ClaimPositive { statement, event },
        positive_commitment,
        &proof.claim_positive_proof,
    )?;
    verify_amount(
        AmountPurpose::ClaimUnusedLimit { statement, event },
        unused_limit_commitment,
        &proof.unused_limit_proof,
    )?;
    let product = decode_product(&proof.product_proof)?;
    if !verify_product(
        &key,
        &mut product_transcript(statement, event),
        &unused,
        &remaining,
        &RistrettoPoint::identity(),
        &product,
    ) {
        return Err("claim amount is not the exact minimum of limit and remaining debt".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn commitment(value: u64, blind: u64) -> Commitment {
        Pedersen::new(b"qomm:defmi:v1")
            .commit_u64(value, &Scalar::from(blind))
            .compress()
            .to_bytes()
    }

    fn commitment128(value: u128, blind: u64) -> Commitment {
        Pedersen::new(b"qomm:defmi:v1")
            .commit(&Scalar::from(value), &Scalar::from(blind))
            .compress()
            .to_bytes()
    }

    fn proof(
        statement: Commitment,
        event: Commitment,
        claim: u64,
        unused: u64,
        remaining: u64,
    ) -> (
        Commitment,
        Commitment,
        Commitment,
        Commitment,
        ClaimLimitProof,
    ) {
        let claim_c = commitment(claim, 7);
        let unused_c = commitment(unused, 11);
        let total_c = commitment(claim + unused, 18);
        let remaining_c = commitment(remaining, 13);
        let p = prove_claim_limit(
            statement,
            event,
            claim_c,
            total_c,
            unused_c,
            remaining_c,
            ClaimLimitWitness {
                claim,
                claim_blinding: Scalar::from(7u64),
                unused_limit: unused,
                unused_limit_blinding: Scalar::from(11u64),
                remaining: remaining as u128,
                remaining_blinding: Scalar::from(13u64),
            },
        )
        .unwrap();
        (claim_c, total_c, unused_c, remaining_c, p)
    }

    #[test]
    fn accepts_debt_limited_and_coverage_limited_claims_without_opening_values() {
        for (unused, remaining) in [(0, 9), (8, 0)] {
            let (claim, total, limit, debt, p) = proof([21; 32], [22; 32], 4, unused, remaining);
            verify_claim_limit([21; 32], [22; 32], claim, total, limit, debt, &p).unwrap();
            let encoded = serde_json::to_vec(&p).unwrap();
            assert_eq!(
                serde_json::from_slice::<ClaimLimitProof>(&encoded).unwrap(),
                p
            );
        }
        let claim = commitment(4, 7);
        let limit = commitment(4, 7);
        let debt_value = u64::MAX as u128 + 1;
        let debt = commitment128(debt_value, 13);
        let proof = prove_claim_limit(
            [21; 32],
            [22; 32],
            claim,
            limit,
            commitment(0, 0),
            debt,
            ClaimLimitWitness {
                claim: 4,
                claim_blinding: Scalar::from(7u64),
                unused_limit: 0,
                unused_limit_blinding: Scalar::ZERO,
                remaining: debt_value,
                remaining_blinding: Scalar::from(13u64),
            },
        )
        .unwrap();
        verify_claim_limit(
            [21; 32],
            [22; 32],
            claim,
            limit,
            commitment(0, 0),
            debt,
            &proof,
        )
        .unwrap();
    }

    #[test]
    fn rejects_zero_claim_nonzero_product_and_stale_context() {
        let key = Pedersen::new(b"qomm:defmi:v1");
        let zero_claim = key.commit_u64(0, &Scalar::from(7u64)).compress().to_bytes();
        let unused = commitment(0, 11);
        let remaining = commitment(0, 13);
        let zero_total = commitment(0, 18);
        assert!(prove_claim_limit(
            [21; 32],
            [22; 32],
            zero_claim,
            zero_total,
            unused,
            remaining,
            ClaimLimitWitness {
                claim: 0,
                claim_blinding: Scalar::from(7u64),
                unused_limit: 0,
                unused_limit_blinding: Scalar::from(11u64),
                remaining: 0,
                remaining_blinding: Scalar::from(13u64),
            }
        )
        .is_err());

        let claim = commitment(4, 7);
        let limit = commitment(2, 11);
        let total = commitment(6, 18);
        let debt = commitment(3, 13);
        assert!(prove_claim_limit(
            [21; 32],
            [22; 32],
            claim,
            total,
            limit,
            debt,
            ClaimLimitWitness {
                claim: 4,
                claim_blinding: Scalar::from(7u64),
                unused_limit: 2,
                unused_limit_blinding: Scalar::from(11u64),
                remaining: 3,
                remaining_blinding: Scalar::from(13u64),
            }
        )
        .is_err());
        for bad_total in [commitment(5, 18), commitment(7, 18), commitment(6, 19)] {
            assert!(prove_claim_limit(
                [21; 32],
                [22; 32],
                claim,
                bad_total,
                limit,
                commitment(0, 13),
                ClaimLimitWitness {
                    claim: 4,
                    claim_blinding: Scalar::from(7u64),
                    unused_limit: 2,
                    unused_limit_blinding: Scalar::from(11u64),
                    remaining: 0,
                    remaining_blinding: Scalar::from(13u64),
                }
            )
            .is_err());
        }
        let (claim, total, limit, debt, p) = proof([21; 32], [22; 32], 4, 0, 0);
        assert!(verify_claim_limit([99; 32], [22; 32], claim, total, limit, debt, &p).is_err());
        assert!(verify_claim_limit([21; 32], [99; 32], claim, total, limit, debt, &p).is_err());
    }
}
