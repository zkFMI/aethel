use aethel_types::Commitment;
use bulletproofs::RangeProof;
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use merlin::Transcript;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use zkfmi_crypto::{
    commitment::HashCommitment,
    mode::{DeploymentCryptoPolicy, ProofSecurity},
    pqc_proof::{
        prove_difference, prove_range, verify_difference, verify_range, AmountOpening,
        CommittedValue, DifferenceStatement, DifferenceWitness, RangeStatement,
        DEFAULT_PQC_PROOF_LEVEL,
    },
};
use zkfmi_zk::{pedersen::Pedersen, range::RangeCtx};

#[derive(Clone, Copy, Debug, Serialize)]
pub enum AmountPurpose {
    AccountBalance {
        account: Commitment,
        sequence: u64,
    },
    GuaranteeCoverage {
        guarantee_id: Commitment,
    },
    FundingSourceBefore {
        statement: Commitment,
    },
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

/// Canonical 32-byte context binding an Aethel `AmountPurpose` into a PQC `HashCommitment`.
pub fn pqc_amount_context(purpose: AmountPurpose) -> Result<[u8; 32], String> {
    let mut hash = Sha256::new();
    hash.update(b"AETHEL:PQC-COLLECTION-RANGE:v1");
    hash.update(serde_json::to_vec(&purpose).map_err(|e| e.to_string())?);
    Ok(hash.finalize().into())
}

/// Prove a 64-bit non-negative amount commitment using SHAKE256 VOLE-in-the-head.
pub fn prove_amount_pqc(
    policy: &DeploymentCryptoPolicy,
    purpose: AmountPurpose,
    opening: &AmountOpening,
) -> Result<(HashCommitment, Vec<u8>), String> {
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PQC amount proof requires PqcMode::On".to_owned())?;
    let ctx = pqc_amount_context(purpose)?;
    let commitment = opening
        .commit(policy, &ctx)
        .map_err(|e| format!("failed to commit PQC amount: {e}"))?;
    let statement = RangeStatement {
        policy: policy.clone(),
        target: CommittedValue::new(ctx, commitment),
        bit_width: 64,
    };
    let proof = prove_range(DEFAULT_PQC_PROOF_LEVEL, &statement, opening)
        .map_err(|e| format!("failed to prove PQC amount: {e}"))?;
    Ok((commitment, proof))
}

/// Verify a 64-bit non-negative PQC amount commitment proof bound to `policy` and `purpose`.
pub fn verify_amount_pqc(
    policy: &DeploymentCryptoPolicy,
    purpose: AmountPurpose,
    commitment: HashCommitment,
    proof: &[u8],
) -> Result<(), String> {
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PQC amount proof requires PqcMode::On".to_owned())?;
    let ctx = pqc_amount_context(purpose)?;
    let statement = RangeStatement {
        policy: policy.clone(),
        target: CommittedValue::new(ctx, commitment),
        bit_width: 64,
    };
    verify_range(DEFAULT_PQC_PROOF_LEVEL, &statement, proof)
        .map_err(|_| "PQC amount proof differs from the canonical collection balance".to_owned())
}

/// Prove in zero knowledge that `before - coverage == remaining` (with no borrow)
/// over account-sequence-scoped salted SHA-512 commitments bound to `policy`,
/// `(account, sequence -> sequence + 1)`, and `guarantee_id`.
///
/// Because `after` uses `AccountBalance { account, sequence: sequence + 1 }`,
/// the resulting commitment opens cleanly as `before` in the next funding at `sequence + 1`.
#[allow(clippy::too_many_arguments)]
pub fn prove_funding_difference_pqc(
    policy: &DeploymentCryptoPolicy,
    account: Commitment,
    sequence: u64,
    guarantee_id: Commitment,
    before: AmountOpening,
    coverage: AmountOpening,
    remaining: AmountOpening,
) -> Result<(HashCommitment, HashCommitment, HashCommitment, Vec<u8>), String> {
    let next_sequence = sequence
        .checked_add(1)
        .ok_or_else(|| "PQC account sequence overflow".to_owned())?;
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PQC funding difference proof requires PqcMode::On".to_owned())?;
    let before_ctx = pqc_amount_context(AmountPurpose::AccountBalance { account, sequence })?;
    let cov_ctx = pqc_amount_context(AmountPurpose::GuaranteeCoverage { guarantee_id })?;
    let rem_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account,
        sequence: next_sequence,
    })?;
    let before_comm = before
        .commit(policy, &before_ctx)
        .map_err(|e| format!("failed to commit PQC funding source balance: {e}"))?;
    let cov_comm = coverage
        .commit(policy, &cov_ctx)
        .map_err(|e| format!("failed to commit PQC funding coverage: {e}"))?;
    let rem_comm = remaining
        .commit(policy, &rem_ctx)
        .map_err(|e| format!("failed to commit PQC funding remaining balance: {e}"))?;
    let stmt = DifferenceStatement {
        policy: policy.clone(),
        before: CommittedValue::new(before_ctx, before_comm),
        delta: CommittedValue::new(cov_ctx, cov_comm),
        after: CommittedValue::new(rem_ctx, rem_comm),
    };
    let proof = prove_difference(
        DEFAULT_PQC_PROOF_LEVEL,
        &stmt,
        &DifferenceWitness {
            before,
            delta: coverage,
            after: remaining,
        },
    )
    .map_err(|e| format!("failed to prove PQC funding difference: {e}"))?;
    Ok((before_comm, cov_comm, rem_comm, proof))
}

/// Verify that `before_comm - coverage_comm == remaining_comm` (no borrow) over
/// the ledger's canonical account-sequence-scoped PQC commitments.
#[allow(clippy::too_many_arguments)]
pub fn verify_funding_difference_pqc(
    policy: &DeploymentCryptoPolicy,
    account: Commitment,
    sequence: u64,
    guarantee_id: Commitment,
    before_comm: HashCommitment,
    coverage_comm: HashCommitment,
    remaining_comm: HashCommitment,
    proof: &[u8],
) -> Result<(), String> {
    let next_sequence = sequence
        .checked_add(1)
        .ok_or_else(|| "PQC account sequence overflow".to_owned())?;
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PQC funding difference proof requires PqcMode::On".to_owned())?;
    let before_ctx = pqc_amount_context(AmountPurpose::AccountBalance { account, sequence })?;
    let cov_ctx = pqc_amount_context(AmountPurpose::GuaranteeCoverage { guarantee_id })?;
    let rem_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account,
        sequence: next_sequence,
    })?;
    let stmt = DifferenceStatement {
        policy: policy.clone(),
        before: CommittedValue::new(before_ctx, before_comm),
        delta: CommittedValue::new(cov_ctx, coverage_comm),
        after: CommittedValue::new(rem_ctx, remaining_comm),
    };
    verify_difference(DEFAULT_PQC_PROOF_LEVEL, &stmt, proof).map_err(|_| {
        "PQC funding difference proof does not match ledger balance and coverage".to_owned()
    })
}

/// Policy-enforcing guard: refuses classical Bulletproofs under `PqcMode::On`.
pub fn verify_amount_for_policy(
    policy: Option<&DeploymentCryptoPolicy>,
    purpose: AmountPurpose,
    commitment: Commitment,
    bytes: &[u8],
) -> Result<(), String> {
    if let Some(p) = policy {
        p.require_proof_security(ProofSecurity::Classical)
            .map_err(|_| {
                "PqcMode::On deployment refuses classical Bulletproofs; submit a PQC VOLE-in-the-head proof"
                    .to_owned()
            })?;
    }
    verify_amount(purpose, commitment, bytes)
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

#[cfg(test)]
mod pqc_tests {
    use super::*;
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    #[test]
    fn pqc_amount_proof_verifies_and_rejects_classical_under_pqc_on() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "aethel-pqc-on-test".to_owned(),
            mode: PqcMode::On,
        };
        let purpose = AmountPurpose::FundingCoverage {
            statement: [0x33; 32],
        };
        let opening = AmountOpening::generate(40_000).unwrap();
        let (comm, proof) = prove_amount_pqc(&policy, purpose, &opening).unwrap();
        verify_amount_pqc(&policy, purpose, comm, &proof).unwrap();

        let wrong_purpose = AmountPurpose::FundingBalance {
            statement: [0x33; 32],
        };
        assert!(verify_amount_pqc(&policy, wrong_purpose, comm, &proof).is_err());

        // Classical Bulletproofs must be refused when PqcMode::On is active.
        assert!(verify_amount_for_policy(Some(&policy), purpose, [0; 32], &[1, 2, 3]).is_err());
    }
}
