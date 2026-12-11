use aethel_types::Commitment;
use bulletproofs::RangeProof;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use merlin::Transcript;
use serde::Serialize;
use std::sync::OnceLock;
use zkfmi_zk::{pedersen::Pedersen, range::RangeCtx};

#[derive(Clone, Copy, Debug, Serialize)]
pub enum AmountPurpose {
    FundingBalance {
        statement: Commitment,
    },
    FundingCoverage {
        statement: Commitment,
    },
    OtherInstallmentCovered {
        installment: u64,
        statement: Commitment,
    },
    Due {
        terms: Commitment,
        installment: u64,
    },
    Movement {
        terms: Commitment,
        installment: u64,
        order: Commitment,
        credit: bool,
    },
    CreditorReceipt {
        statement: Commitment,
    },
    ClaimAllocation {
        claim: Commitment,
        event: Commitment,
        installment: u64,
    },
    ClaimRemainder {
        claim: Commitment,
        event: Commitment,
        installment: u64,
    },
    ClaimPositive {
        statement: Commitment,
        event: Commitment,
    },
    ClaimUnusedLimit {
        statement: Commitment,
        event: Commitment,
    },
    Shortfall {
        terms: Commitment,
        installment: u64,
        evaluated_at: u64,
        paid: Commitment,
    },
}

fn transcript(purpose: AmountPurpose) -> Result<Transcript, String> {
    let mut t = Transcript::new(b"AETHEL:ONCHAIN-COLLECTION-RANGE:v1");
    t.append_message(
        b"purpose",
        &serde_json::to_vec(&purpose).map_err(|e| e.to_string())?,
    );
    Ok(t)
}
fn range() -> &'static RangeCtx {
    static CTX: OnceLock<RangeCtx> = OnceLock::new();
    CTX.get_or_init(|| RangeCtx::new(64, 1))
}

/// Use the native account Pedersen generators. For a shortfall, supply due minus
/// all credits minus one unit and the due blinding minus the credit blindings.
pub fn prove_amount(
    purpose: AmountPurpose,
    amount: u64,
    blinding: Scalar,
) -> Result<Vec<u8>, String> {
    let (proof, _) = range().prove(&mut transcript(purpose)?, &[amount], &[blinding])?;
    Ok(proof.to_bytes())
}

pub fn verify_amount(
    purpose: AmountPurpose,
    commitment: Commitment,
    bytes: &[u8],
) -> Result<(), String> {
    let proof = RangeProof::from_bytes(bytes).map_err(|_| "invalid collection range proof")?;
    if !range().verify(
        &mut transcript(purpose)?,
        &proof,
        &[CompressedRistretto(commitment)],
    ) {
        return Err("amount proof differs from the canonical collection balance".into());
    }
    Ok(())
}
fn point(bytes: Commitment) -> Result<RistrettoPoint, String> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or_else(|| "invalid collection commitment".into())
}
pub(super) fn add(a: Commitment, b: Commitment) -> Result<Commitment, String> {
    Ok((point(a)? + point(b)?).compress().to_bytes())
}
pub(super) fn subtract(a: Commitment, b: Commitment) -> Result<Commitment, String> {
    Ok((point(a)? - point(b)?).compress().to_bytes())
}
pub(super) fn shortfall_minus_one(due: Commitment, paid: Commitment) -> Result<Commitment, String> {
    Ok(
        (point(due)? - point(paid)? - Pedersen::new(b"qomm:defmi:v1").g)
            .compress()
            .to_bytes(),
    )
}
