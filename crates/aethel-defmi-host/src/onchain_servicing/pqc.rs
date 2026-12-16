//! Complete post-quantum (`PqcMode::On`) Aethel guarantee funding, on-chain servicing,
//! shortfall assessment, claim allocation, and refund state machine backed exclusively
//! by `zkfmi-crypto::pqc_proof` (SHA-512 commitments + SHAKE256 VOLE-in-the-head) and
//! ledger-registered ML-DSA-65 owner keys — zero Ristretto, zero Bulletproofs, zero FROST.

use aethel_types::{Commitment, Identifier, ZERO};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(test)]
use zkfmi_crypto::pqc_proof::{
    prove_balance, prove_difference, prove_range, BalanceWitness, DifferenceWitness,
};
use zkfmi_crypto::{
    backend::MlDsa65Verifier,
    commitment::HashCommitment,
    key::KeyPurpose,
    mode::{DeploymentCryptoPolicy, PqcMode, ProofSecurity},
    pqc_proof::{
        verify_balance, verify_difference, verify_range, AmountOpening, BalanceStatement,
        CommittedValue, DifferenceStatement, RangeStatement, DEFAULT_PQC_PROOF_LEVEL,
    },
    traits::Verifier as _,
};

use crate::onchain_servicing::{
    pqc_amount_context, verify_amount_pqc, verify_funding_difference_pqc, AmountPurpose,
};
use crate::state::{id_key, PqcLedgerState};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcFundedGuarantee {
    pub guarantee_id: Identifier,
    pub stream_id: Identifier,
    pub source_handle: Identifier,
    pub beneficiary_handle: Identifier,
    pub coverage_commitment: Vec<u8>,
    pub funding_statement: Commitment,
    pub settled_claim: Option<Vec<u8>>,
    pub refunded: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcInstallment {
    pub due_at: u64,
    pub due_commitment: Vec<u8>,
    pub paid_commitment: Vec<u8>,
    pub paid_sequence: u64,
    pub recovered_commitment: Vec<u8>,
    pub recovered_sequence: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcAssessment {
    pub evaluated_at: u64,
    pub missed: Vec<u64>,
    pub event_digest: Commitment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcCollectionBook {
    pub stream_id: Identifier,
    pub creditor_provider: Identifier,
    pub installments: Vec<PqcInstallment>,
    pub assessment: Option<PqcAssessment>,
}

fn ctx_for(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"AETHEL:PQC-SERVICING:v1");
    hash.update((tag.len() as u64).to_be_bytes());
    hash.update(tag);
    for p in parts {
        hash.update((p.len() as u64).to_be_bytes());
        hash.update(p);
    }
    hash.finalize().into()
}

pub fn installment_due_ctx(stream_id: &Identifier, installment: u64) -> [u8; 32] {
    ctx_for(b"due", &[stream_id, &installment.to_be_bytes()])
}

pub fn installment_paid_ctx(stream_id: &Identifier, installment: u64, seq: u64) -> [u8; 32] {
    ctx_for(
        b"paid",
        &[stream_id, &installment.to_be_bytes(), &seq.to_be_bytes()],
    )
}

pub fn installment_payment_delta_ctx(
    stream_id: &Identifier,
    installment: u64,
    seq: u64,
) -> [u8; 32] {
    ctx_for(
        b"payment-delta",
        &[stream_id, &installment.to_be_bytes(), &seq.to_be_bytes()],
    )
}

pub fn installment_shortfall_ctx(
    stream_id: &Identifier,
    installment: u64,
    evaluated_at: u64,
) -> [u8; 32] {
    ctx_for(
        b"shortfall-minus-one",
        &[
            stream_id,
            &installment.to_be_bytes(),
            &evaluated_at.to_be_bytes(),
        ],
    )
}

pub fn installment_unit_ctx(
    stream_id: &Identifier,
    installment: u64,
    evaluated_at: u64,
) -> [u8; 32] {
    ctx_for(
        b"shortfall-unit-one",
        &[
            stream_id,
            &installment.to_be_bytes(),
            &evaluated_at.to_be_bytes(),
        ],
    )
}

pub fn installment_recovered_ctx(stream_id: &Identifier, installment: u64, seq: u64) -> [u8; 32] {
    ctx_for(
        b"recovered",
        &[stream_id, &installment.to_be_bytes(), &seq.to_be_bytes()],
    )
}

pub fn claim_amount_ctx(guarantee_id: &Identifier, operation_id: &Commitment) -> [u8; 32] {
    ctx_for(b"claim-amount", &[guarantee_id, operation_id])
}

pub fn claim_unused_ctx(guarantee_id: &Identifier, operation_id: &Commitment) -> [u8; 32] {
    ctx_for(b"claim-unused", &[guarantee_id, operation_id])
}

pub fn claim_debt_remainder_ctx(
    stream_id: &Identifier,
    installment: u64,
    operation_id: &Commitment,
) -> [u8; 32] {
    ctx_for(
        b"claim-debt-remainder",
        &[stream_id, &installment.to_be_bytes(), operation_id],
    )
}

pub fn creditor_payment_signing_message(
    stream_id: &Identifier,
    installment: u64,
    next_sequence: u64,
    payment_commitment: &[u8; 64],
    new_paid_commitment: &[u8; 64],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"AETHEL:PQC-CREDITOR-PAYMENT:v1")
        .chain_update(stream_id)
        .chain_update(installment.to_be_bytes())
        .chain_update(next_sequence.to_be_bytes())
        .chain_update(payment_commitment)
        .chain_update(new_paid_commitment)
        .finalize()
        .into()
}

fn to_64(bytes: &[u8], label: &str) -> Result<[u8; 64], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 64 bytes"))
}

fn require_pqc_on(
    policy: Option<&DeploymentCryptoPolicy>,
) -> Result<&DeploymentCryptoPolicy, String> {
    let active = policy
        .filter(|p| p.mode == PqcMode::On)
        .ok_or("PQC servicing/funding operation requires a PqcMode::On deployment")?;
    active
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PqcMode::On required".to_owned())?;
    Ok(active)
}

/// Pure PQC guarantee funding transition (zero Ristretto, zero FROST).
/// Binds the funded guarantee permanently to `(stream_id, beneficiary_handle)`.
#[allow(clippy::too_many_arguments)]
pub fn apply_pqc_funding(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc: &mut PqcLedgerState,
    guarantee_id: Identifier,
    stream_id: Identifier,
    source_handle: Identifier,
    beneficiary_handle: Identifier,
    statement: Commitment,
    owner_pq_signature: &[u8],
    remaining_balance_comm: [u8; 64],
    remaining_range_proof: &[u8],
    coverage_range_proof: &[u8],
    difference_proof: &[u8],
) -> Result<(), String> {
    if guarantee_id == ZERO
        || stream_id == ZERO
        || source_handle == ZERO
        || beneficiary_handle == ZERO
    {
        return Err(
            "PQC funding requires non-zero guarantee, stream, source, and beneficiary ids".into(),
        );
    }
    let active = require_pqc_on(policy)?;
    let g_key = id_key(&guarantee_id);
    if pqc.funded_guarantees.contains_key(&g_key) {
        return Err("PQC guarantee is already funded".into());
    }
    let owner_pk = pqc
        .owner_pq_key(&source_handle)
        .ok_or("funding account lacks a registered ML-DSA-65 owner key")?;
    MlDsa65Verifier
        .verify(
            KeyPurpose::SettlementInstruction,
            owner_pk,
            &statement,
            owner_pq_signature,
        )
        .map_err(|_| "registered owner ML-DSA-65 signature invalid for PQC funding".to_owned())?;

    let seq = pqc.account_sequence(&source_handle);
    let next_seq = seq.checked_add(1).ok_or("PQC account sequence overflow")?;
    let before_comm = pqc.account_balance(&source_handle)?;
    let coverage_comm = pqc.guarantee_coverage(&guarantee_id)?;

    verify_funding_difference_pqc(
        active,
        source_handle,
        seq,
        guarantee_id,
        HashCommitment(before_comm),
        HashCommitment(coverage_comm),
        HashCommitment(remaining_balance_comm),
        difference_proof,
    )?;
    verify_amount_pqc(
        active,
        AmountPurpose::AccountBalance {
            account: source_handle,
            sequence: next_seq,
        },
        HashCommitment(remaining_balance_comm),
        remaining_range_proof,
    )?;
    verify_amount_pqc(
        active,
        AmountPurpose::GuaranteeCoverage { guarantee_id },
        HashCommitment(coverage_comm),
        coverage_range_proof,
    )?;

    pqc.set_account_balance(source_handle, remaining_balance_comm);
    pqc.set_account_sequence(source_handle, next_seq);
    pqc.funded_guarantees.insert(
        g_key,
        PqcFundedGuarantee {
            guarantee_id,
            stream_id,
            source_handle,
            beneficiary_handle,
            coverage_commitment: coverage_comm.to_vec(),
            funding_statement: statement,
            settled_claim: None,
            refunded: false,
        },
    );
    Ok(())
}

/// Pure PQC guarantee refund back to the funding source account (`after == before + coverage`).
pub fn apply_pqc_refund(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc: &mut PqcLedgerState,
    guarantee_id: Identifier,
    new_source_balance_comm: [u8; 64],
    balance_proof: &[u8],
) -> Result<(), String> {
    let active = require_pqc_on(policy)?;
    let g_key = id_key(&guarantee_id);
    let funded = pqc
        .funded_guarantees
        .get(&g_key)
        .ok_or("unknown PQC funded guarantee")?
        .clone();
    if funded.refunded || funded.settled_claim.is_some() {
        return Err("PQC funded guarantee is already settled or refunded".into());
    }
    let seq = pqc.account_sequence(&funded.source_handle);
    let next_seq = seq.checked_add(1).ok_or("PQC account sequence overflow")?;
    let before_comm = pqc.account_balance(&funded.source_handle)?;
    let cov_comm = to_64(&funded.coverage_commitment, "coverage_commitment")?;
    let before_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: funded.source_handle,
        sequence: seq,
    })?;
    let cov_ctx = pqc_amount_context(AmountPurpose::GuaranteeCoverage { guarantee_id })?;
    let after_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: funded.source_handle,
        sequence: next_seq,
    })?;
    let stmt = BalanceStatement {
        policy: active.clone(),
        inputs: vec![
            CommittedValue::new(before_ctx, HashCommitment(before_comm)),
            CommittedValue::new(cov_ctx, HashCommitment(cov_comm)),
        ],
        outputs: vec![CommittedValue::new(
            after_ctx,
            HashCommitment(new_source_balance_comm),
        )],
    };
    verify_balance(DEFAULT_PQC_PROOF_LEVEL, &stmt, balance_proof)
        .map_err(|_| "PQC refund balance conservation proof failed".to_owned())?;

    pqc.set_account_balance(funded.source_handle, new_source_balance_comm);
    pqc.set_account_sequence(funded.source_handle, next_seq);
    if let Some(entry) = pqc.funded_guarantees.get_mut(&g_key) {
        entry.refunded = true;
    }
    Ok(())
}

/// PQC servicing actions replacing classical Bulletproofs under `PqcMode::On`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum PqcServicingAction {
    RegisterTerms {
        stream_id: Identifier,
        creditor_provider: Identifier,
        due_dates: Vec<u64>,
        due_commitments: Vec<Vec<u8>>,
        due_proofs: Vec<Vec<u8>>,
        /// 64-byte opening salts used on-chain to compute guaranteed-zero initial `paid` commitments.
        zero_paid_salts: Vec<Vec<u8>>,
        /// 64-byte opening salts used on-chain to compute guaranteed-zero initial `recovered` commitments.
        zero_recovered_salts: Vec<Vec<u8>>,
    },
    PostPayment {
        stream_id: Identifier,
        installment: u64,
        payment_commitment: Vec<u8>,
        new_paid_commitment: Vec<u8>,
        payment_range_proof: Vec<u8>,
        sum_balance_proof: Vec<u8>,
        /// ML-DSA-65 signature by the registered `creditor_provider` confirming receipt of payment.
        creditor_pq_signature: Vec<u8>,
    },
    AssessShortfall {
        stream_id: Identifier,
        installment: u64,
        evaluated_at: u64,
        /// Opening salt to constant `1` under `installment_unit_ctx` (verified directly).
        unit_one_salt: Vec<u8>,
        shortfall_minus_one_commitment: Vec<u8>,
        shortfall_range_proof: Vec<u8>,
        /// Proves `paid + 1 + shortfall_minus_one == due`, hence `paid < due`.
        shortfall_balance_proof: Vec<u8>,
    },
}

pub fn apply_pqc_servicing(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc: &mut PqcLedgerState,
    action: PqcServicingAction,
    now: u64,
) -> Result<(), String> {
    let active = require_pqc_on(policy)?;
    match action {
        PqcServicingAction::RegisterTerms {
            stream_id,
            creditor_provider,
            due_dates,
            due_commitments,
            due_proofs,
            zero_paid_salts,
            zero_recovered_salts,
        } => {
            if stream_id == ZERO
                || creditor_provider == ZERO
                || due_dates.is_empty()
                || due_dates.len() != due_commitments.len()
                || due_dates.len() != due_proofs.len()
                || due_dates.len() != zero_paid_salts.len()
                || due_dates.len() != zero_recovered_salts.len()
            {
                return Err("invalid PQC servicing terms".into());
            }
            if pqc.owner_pq_key(&creditor_provider).is_none() {
                return Err("creditor_provider lacks a registered ML-DSA-65 key".into());
            }
            let key = id_key(&stream_id);
            if pqc.servicing_books.contains_key(&key) {
                return Err("PQC servicing book already registered".into());
            }
            let mut installments = Vec::with_capacity(due_dates.len());
            for i in 0..due_dates.len() {
                let inst_num = i as u64 + 1;
                let due_comm = to_64(&due_commitments[i], "due_commitment")?;
                let paid_salt = to_64(&zero_paid_salts[i], "zero_paid_salt")?;
                let rec_salt = to_64(&zero_recovered_salts[i], "zero_recovered_salt")?;
                // Compute exact zero commitments on-chain so non-zero initial balances cannot be forged.
                let paid_comm = AmountOpening::new(
                    0,
                    zkfmi_crypto::commitment::HashOpening::from_secret_bytes(paid_salt),
                )
                .commit(active, &installment_paid_ctx(&stream_id, inst_num, 0))
                .map_err(|_| "failed to commit zero initial paid amount".to_owned())?;
                let rec_comm = AmountOpening::new(
                    0,
                    zkfmi_crypto::commitment::HashOpening::from_secret_bytes(rec_salt),
                )
                .commit(active, &installment_recovered_ctx(&stream_id, inst_num, 0))
                .map_err(|_| "failed to commit zero initial recovered amount".to_owned())?;
                let due_ctx = installment_due_ctx(&stream_id, inst_num);
                verify_range(
                    DEFAULT_PQC_PROOF_LEVEL,
                    &RangeStatement {
                        policy: active.clone(),
                        target: CommittedValue::new(due_ctx, HashCommitment(due_comm)),
                        bit_width: 64,
                    },
                    &due_proofs[i],
                )
                .map_err(|_| "invalid PQC installment due range proof".to_owned())?;
                installments.push(PqcInstallment {
                    due_at: due_dates[i],
                    due_commitment: due_comm.to_vec(),
                    paid_commitment: paid_comm.0.to_vec(),
                    paid_sequence: 0,
                    recovered_commitment: rec_comm.0.to_vec(),
                    recovered_sequence: 0,
                });
            }
            pqc.servicing_books.insert(
                key,
                PqcCollectionBook {
                    stream_id,
                    creditor_provider,
                    installments,
                    assessment: None,
                },
            );
            Ok(())
        }
        PqcServicingAction::PostPayment {
            stream_id,
            installment,
            payment_commitment,
            new_paid_commitment,
            payment_range_proof,
            sum_balance_proof,
            creditor_pq_signature,
        } => {
            let key = id_key(&stream_id);
            let creditor_provider = pqc
                .servicing_books
                .get(&key)
                .ok_or("unknown PQC servicing book")?
                .creditor_provider;
            let creditor_pk = pqc
                .owner_pq_key(&creditor_provider)
                .ok_or("creditor_provider lacks a registered ML-DSA-65 key")?
                .to_vec();
            let book = pqc
                .servicing_books
                .get_mut(&key)
                .ok_or("unknown PQC servicing book")?;
            let idx = usize::try_from(installment.checked_sub(1).ok_or("invalid installment")?)
                .map_err(|_| "installment index overflow")?;
            let row = book
                .installments
                .get_mut(idx)
                .ok_or("unknown installment")?;
            let next_seq = row
                .paid_sequence
                .checked_add(1)
                .ok_or("paid sequence overflow")?;
            let old_paid = to_64(&row.paid_commitment, "paid_commitment")?;
            let pay_comm = to_64(&payment_commitment, "payment_commitment")?;
            let new_paid = to_64(&new_paid_commitment, "new_paid_commitment")?;
            let sig_msg = creditor_payment_signing_message(
                &stream_id,
                installment,
                next_seq,
                &pay_comm,
                &new_paid,
            );
            MlDsa65Verifier
                .verify(
                    KeyPurpose::SettlementInstruction,
                    &creditor_pk,
                    &sig_msg,
                    &creditor_pq_signature,
                )
                .map_err(|_| {
                    "creditor ML-DSA-65 signature invalid for PQC payment posting".to_owned()
                })?;
            let old_ctx = installment_paid_ctx(&stream_id, installment, row.paid_sequence);
            let pay_ctx = installment_payment_delta_ctx(&stream_id, installment, next_seq);
            let new_ctx = installment_paid_ctx(&stream_id, installment, next_seq);

            verify_range(
                DEFAULT_PQC_PROOF_LEVEL,
                &RangeStatement {
                    policy: active.clone(),
                    target: CommittedValue::new(pay_ctx, HashCommitment(pay_comm)),
                    bit_width: 64,
                },
                &payment_range_proof,
            )
            .map_err(|_| "invalid PQC payment range proof".to_owned())?;
            verify_balance(
                DEFAULT_PQC_PROOF_LEVEL,
                &BalanceStatement {
                    policy: active.clone(),
                    inputs: vec![
                        CommittedValue::new(old_ctx, HashCommitment(old_paid)),
                        CommittedValue::new(pay_ctx, HashCommitment(pay_comm)),
                    ],
                    outputs: vec![CommittedValue::new(new_ctx, HashCommitment(new_paid))],
                },
                &sum_balance_proof,
            )
            .map_err(|_| "invalid PQC payment sum proof".to_owned())?;
            row.paid_commitment = new_paid.to_vec();
            row.paid_sequence = next_seq;
            book.assessment = None;
            Ok(())
        }
        PqcServicingAction::AssessShortfall {
            stream_id,
            installment,
            evaluated_at,
            unit_one_salt,
            shortfall_minus_one_commitment,
            shortfall_range_proof,
            shortfall_balance_proof,
        } => {
            if evaluated_at > now {
                return Err("shortfall evaluation time is in the future".into());
            }
            let key = id_key(&stream_id);
            let book = pqc
                .servicing_books
                .get_mut(&key)
                .ok_or("unknown PQC servicing book")?;
            let idx = usize::try_from(installment.checked_sub(1).ok_or("invalid installment")?)
                .map_err(|_| "installment index overflow")?;
            let row = book.installments.get(idx).ok_or("unknown installment")?;
            if evaluated_at <= row.due_at {
                return Err("installment has not matured yet".into());
            }
            let due_comm = to_64(&row.due_commitment, "due_commitment")?;
            let paid_comm = to_64(&row.paid_commitment, "paid_commitment")?;
            let sf_comm = to_64(&shortfall_minus_one_commitment, "shortfall_minus_one")?;
            let unit_salt: [u8; 64] = to_64(&unit_one_salt, "unit_one_salt")?;
            let unit_ctx = installment_unit_ctx(&stream_id, installment, evaluated_at);
            let unit_opening = AmountOpening::new(
                1,
                zkfmi_crypto::commitment::HashOpening::from_secret_bytes(unit_salt),
            );
            let unit_comm = unit_opening
                .commit(active, &unit_ctx)
                .map_err(|_| "failed to compute unit-one commitment".to_owned())?;
            let sf_ctx = installment_shortfall_ctx(&stream_id, installment, evaluated_at);
            verify_range(
                DEFAULT_PQC_PROOF_LEVEL,
                &RangeStatement {
                    policy: active.clone(),
                    target: CommittedValue::new(sf_ctx, HashCommitment(sf_comm)),
                    bit_width: 64,
                },
                &shortfall_range_proof,
            )
            .map_err(|_| "invalid PQC shortfall range proof".to_owned())?;
            // Proves `paid + 1 + shortfall_minus_one == due`, i.e., `paid < due`.
            verify_balance(
                DEFAULT_PQC_PROOF_LEVEL,
                &BalanceStatement {
                    policy: active.clone(),
                    inputs: vec![
                        CommittedValue::new(
                            installment_paid_ctx(&stream_id, installment, row.paid_sequence),
                            HashCommitment(paid_comm),
                        ),
                        CommittedValue::new(unit_ctx, unit_comm),
                        CommittedValue::new(sf_ctx, HashCommitment(sf_comm)),
                    ],
                    outputs: vec![CommittedValue::new(
                        installment_due_ctx(&stream_id, installment),
                        HashCommitment(due_comm),
                    )],
                },
                &shortfall_balance_proof,
            )
            .map_err(|_| "PQC shortfall proof does not prove paid < due".to_owned())?;
            let event_digest: [u8; 32] = Sha256::new()
                .chain_update(b"AETHEL:PQC-SHORTFALL-EVENT:v1")
                .chain_update(stream_id)
                .chain_update(installment.to_be_bytes())
                .chain_update(evaluated_at.to_be_bytes())
                .finalize()
                .into();
            book.assessment = Some(PqcAssessment {
                evaluated_at,
                missed: vec![installment],
                event_digest,
            });
            Ok(())
        }
    }
}

/// Pure PQC guarantee claim settlement:
/// - verifies `funded.stream_id == stream_id` and `funded.beneficiary_handle == payee_handle`
/// - verifies `claim <= coverage` via `DifferenceStatement`
/// - verifies `paid + claim + debt_remainder == due` (so `claim <= remaining_debt`,
///   binding the claim ceiling strictly to the assessed missed installment!)
/// - verifies `payee_before + claim == payee_after` and updates payee balance atomically.
///
/// Uses `operation_id` (not `statement`) for commitment contexts so callers can compute
/// commitments before deriving the quorum approval `statement` with zero circularity.
#[allow(clippy::too_many_arguments)]
pub fn apply_pqc_claim(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc: &mut PqcLedgerState,
    operation_id: Commitment,
    guarantee_id: Identifier,
    stream_id: Identifier,
    installment: u64,
    payee_handle: Identifier,
    claim_amount_comm: [u8; 64],
    unused_coverage_comm: [u8; 64],
    coverage_diff_proof: &[u8],
    debt_remainder_comm: [u8; 64],
    debt_cap_proof: &[u8],
    new_payee_balance_comm: [u8; 64],
    payee_credit_proof: &[u8],
) -> Result<(), String> {
    let active = require_pqc_on(policy)?;
    let g_key = id_key(&guarantee_id);
    let funded = pqc
        .funded_guarantees
        .get(&g_key)
        .ok_or("unknown PQC funded guarantee")?
        .clone();
    if funded.refunded || funded.settled_claim.is_some() {
        return Err("PQC funded guarantee is already settled or refunded".into());
    }
    if funded.stream_id != stream_id || funded.beneficiary_handle != payee_handle {
        return Err(
            "PQC claim stream_id or payee_handle does not match the funded guarantee".into(),
        );
    }
    let book = pqc
        .servicing_books
        .get(&id_key(&stream_id))
        .ok_or("unknown PQC servicing book")?;
    let assessment = book
        .assessment
        .as_ref()
        .ok_or("PQC claim requires a verified shortfall assessment")?;
    if !assessment.missed.contains(&installment) {
        return Err("PQC claim installment is not in the verified shortfall assessment".into());
    }
    let idx = usize::try_from(installment.checked_sub(1).ok_or("invalid installment")?)
        .map_err(|_| "installment index overflow")?;
    let row = book.installments.get(idx).ok_or("unknown installment")?;
    let due_comm = to_64(&row.due_commitment, "due_commitment")?;
    let paid_comm = to_64(&row.paid_commitment, "paid_commitment")?;

    let cov_comm = to_64(&funded.coverage_commitment, "coverage_commitment")?;
    let cov_ctx = pqc_amount_context(AmountPurpose::GuaranteeCoverage { guarantee_id })?;
    let claim_ctx = claim_amount_ctx(&guarantee_id, &operation_id);
    let unused_ctx = claim_unused_ctx(&guarantee_id, &operation_id);
    let debt_rem_ctx = claim_debt_remainder_ctx(&stream_id, installment, &operation_id);

    // 1. Coverage ceiling: coverage - claim == unused (>= 0).
    verify_difference(
        DEFAULT_PQC_PROOF_LEVEL,
        &DifferenceStatement {
            policy: active.clone(),
            before: CommittedValue::new(cov_ctx, HashCommitment(cov_comm)),
            delta: CommittedValue::new(claim_ctx, HashCommitment(claim_amount_comm)),
            after: CommittedValue::new(unused_ctx, HashCommitment(unused_coverage_comm)),
        },
        coverage_diff_proof,
    )
    .map_err(|_| "PQC claim exceeds guarantee coverage".to_owned())?;

    // 2. Shortfall ceiling: paid + claim + debt_remainder == due (so claim <= due - paid).
    verify_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: active.clone(),
            inputs: vec![
                CommittedValue::new(
                    installment_paid_ctx(&stream_id, installment, row.paid_sequence),
                    HashCommitment(paid_comm),
                ),
                CommittedValue::new(claim_ctx, HashCommitment(claim_amount_comm)),
                CommittedValue::new(debt_rem_ctx, HashCommitment(debt_remainder_comm)),
            ],
            outputs: vec![CommittedValue::new(
                installment_due_ctx(&stream_id, installment),
                HashCommitment(due_comm),
            )],
        },
        debt_cap_proof,
    )
    .map_err(|_| "PQC claim exceeds assessed installment shortfall".to_owned())?;

    // 3. Credit the bound beneficiary's PQC account balance.
    let payee_seq = pqc.account_sequence(&payee_handle);
    let next_payee_seq = payee_seq
        .checked_add(1)
        .ok_or("PQC payee sequence overflow")?;
    let payee_before = pqc.account_balance(&payee_handle)?;
    let payee_before_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: payee_handle,
        sequence: payee_seq,
    })?;
    let payee_after_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: payee_handle,
        sequence: next_payee_seq,
    })?;
    verify_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: active.clone(),
            inputs: vec![
                CommittedValue::new(payee_before_ctx, HashCommitment(payee_before)),
                CommittedValue::new(claim_ctx, HashCommitment(claim_amount_comm)),
            ],
            outputs: vec![CommittedValue::new(
                payee_after_ctx,
                HashCommitment(new_payee_balance_comm),
            )],
        },
        payee_credit_proof,
    )
    .map_err(|_| "PQC claim payee credit proof failed".to_owned())?;

    pqc.set_account_balance(payee_handle, new_payee_balance_comm);
    pqc.set_account_sequence(payee_handle, next_payee_seq);
    if let Some(entry) = pqc.funded_guarantees.get_mut(&g_key) {
        entry.settled_claim = Some(claim_amount_comm.to_vec());
    }
    Ok(())
}

#[cfg(test)]
#[path = "pqc_tests.rs"]
mod tests;
