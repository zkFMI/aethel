use super::{
    aethel::{
        domain_field, ensure_global_operation_unused, record_global_operation,
        validate_provider_runtime,
    },
    authorize, require_keys,
};
use crate::{
    collateral::{
        cash_lock_intent, claim_intent, settlement_digest, CashLock, FundedGuarantee,
        GuaranteeFunding, GuaranteeRefund, GuaranteeSettlement,
    },
    onchain_servicing::{
        verify_amount_for_policy, verify_amount_pqc, verify_funding_difference_pqc, AmountPurpose,
        ClaimAllocation, ClaimLimitProof,
    },
    state::{id_key, State},
};
use aethel_core::{GuaranteeClaim, GuaranteeStatus, ProviderCapability};
use aethel_zkpi::frost;
use defmi::facility::{QuorumAuthorizer, ZERO};
use defmi_avalanche_vm::{
    application_cash::{difference, FundedHold},
    application_note::ReceivableSpend,
};
use serde_json::{Map, Value};
use zkfmi_crypto::{
    backend::MlDsa65Verifier,
    commitment::HashCommitment,
    key::KeyPurpose,
    mode::{DeploymentCryptoPolicy, PqcMode},
    traits::Verifier as _,
};

/// If a party uses its collection account for a guarantee movement, advance
/// its native cursor without counting the same money as a borrower repayment.
fn collection_cursors(
    state: &State,
    handles: &[[u8; 32]],
) -> Result<Vec<(String, usize, [u8; 32])>, String> {
    let mut result = Vec::new();
    for (stream, book) in &state.servicing.books {
        for (index, (row, cursor)) in book
            .terms
            .installments
            .iter()
            .zip(&book.cursors)
            .enumerate()
        {
            let handle = row.collection_handle;
            if !handles.contains(&handle) {
                continue;
            }
            let account = state
                .accounts
                .get(&id_key(&handle))
                .ok_or("missing native collection account")?;
            if account.commitment != cursor.balance || account.sequence != cursor.sequence {
                return Err(
                    "collection account has an unreconciled movement before guarantee settlement"
                        .into(),
                );
            }
            result.push((stream.clone(), index, handle));
        }
    }
    Ok(result)
}
fn advance_cursors(state: &mut State, cursors: Vec<(String, usize, [u8; 32])>) {
    for (stream, index, handle) in cursors {
        let account = state.accounts[&id_key(&handle)].clone();
        let cursor = &mut state
            .servicing
            .books
            .get_mut(&stream)
            .expect("validated collection book")
            .cursors[index];
        cursor.balance = account.commitment;
        cursor.sequence = account.sequence;
    }
}

pub(super) fn fund(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
    now: u64,
) -> Result<[u8; 32], String> {
    const REQUIRED_FUND_KEYS: &[&str] = &[
        "request",
        "sourceProof",
        "coverageProof",
        "ownerSignature",
        "providerSignature",
        "approval",
        "expectedBeforeRoot",
    ];
    for key in REQUIRED_FUND_KEYS {
        if !params.contains_key(*key) {
            return Err(format!("missing required funding parameter {key}"));
        }
    }
    const OPTIONAL_PQC_FUND_KEYS: &[&str] = &[
        "ownerPqPublicKey",
        "ownerPqSignature",
        "sourcePqcCommitment",
        "sourcePqcProof",
        "coveragePqcCommitment",
        "coveragePqcProof",
        "fundingDifferencePqcProof",
    ];
    for key in params.keys() {
        if !REQUIRED_FUND_KEYS.contains(&key.as_str())
            && !OPTIONAL_PQC_FUND_KEYS.contains(&key.as_str())
        {
            return Err(format!("unexpected funding parameter {key}"));
        }
    }
    let request: GuaranteeFunding = domain_field(params, "request")?;
    let statement = request.statement()?;
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    let key = id_key(&request.guarantee_id);
    let guarantee = state
        .aethel
        .guarantees
        .get(&key)
        .ok_or("unknown guarantee to fund")?;
    if !matches!(
        guarantee.status,
        GuaranteeStatus::Available | GuaranteeStatus::Bound
    ) || now > guarantee.valid_until
        || state.collateral.contains_key(&key)
    {
        return Err("guarantee cannot accept this cash funding".into());
    }
    let asset = state
        .credit_facilities
        .get(&id_key(&guarantee.backing.facility_id))
        .ok_or("missing guarantee facility")?
        .rail_asset_id;
    request.recovery_slot.validate()?;
    if state
        .collateral
        .values()
        .any(|g| g.recovery_slot.one_time == request.recovery_slot.one_time)
        || state
            .notes
            .values()
            .any(|n| n.one_time == request.recovery_slot.one_time)
    {
        return Err("guarantee funding requires a fresh recovery note key".into());
    }
    let cash = FundedHold {
        facility: guarantee.backing.facility_id,
        hold: guarantee.backing.hold_id,
        asset,
        source: request.source_handle,
        coverage: guarantee.coverage_commitment,
        funding_statement: statement,
        draw: None,
    };
    let consent = request.owner_message(state.root(), cash.coverage, cash.hold)?;
    validate_provider_runtime(
        state,
        guarantee.provider_id,
        ProviderCapability::Guarantor,
        now,
    )?;
    state
        .aethel
        .provider(&guarantee.provider_id)
        .map_err(|e| e.to_string())?
        .verify_new_signature(
            &consent,
            &domain_field::<Vec<u8>>(params, "providerSignature")?,
            now,
        )
        .map_err(|e| format!("guarantee provider did not designate this funding account: {e}"))?;
    let owner = frost::VerifyingKey::deserialize(&cash.source)
        .map_err(|_| "invalid funding owner handle")?;
    let signature =
        frost::Signature::deserialize(&domain_field::<Vec<u8>>(params, "ownerSignature")?)
            .map_err(|_| "invalid funding owner signature")?;
    owner
        .verify(&consent, &signature)
        .map_err(|_| "cash source owner did not authorize this guarantee funding")?;
    verify_owner_pq_consent(
        state.deployment_crypto_policy.as_ref(),
        &state.pqc,
        &cash.source,
        params,
        &consent,
    )?;
    let next_pqc_balance = verify_funding_amount_proofs(
        state.deployment_crypto_policy.as_ref(),
        &state.pqc,
        &cash.source,
        request.source_sequence,
        &request.guarantee_id,
        params,
        statement,
        difference(request.source_before, cash.coverage)?,
        cash.coverage,
    )?;
    let cursors = collection_cursors(state, &[cash.source])?;
    cash.fund(state, request.source_before, request.source_sequence, now)?;
    if let Some(remaining_pqc) = next_pqc_balance {
        state.pqc.set_account_balance(cash.source, remaining_pqc);
    }
    advance_cursors(state, cursors);
    state.collateral.insert(
        key,
        FundedGuarantee {
            cash,
            recovery_slot: request.recovery_slot,
            recovery_note: None,
        },
    );
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn refund(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
    now: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: GuaranteeRefund = domain_field(params, "request")?;
    let statement = request.statement()?;
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    let key = id_key(&request.guarantee_id);
    let mut cash = state
        .collateral
        .get(&key)
        .ok_or("unknown funded guarantee")?
        .clone();
    let cursors = collection_cursors(state, &[cash.source])?;
    cash.cash.settle(state, ZERO, ZERO, statement, now)?;
    advance_cursors(state, cursors);
    let guarantee = state
        .aethel
        .guarantees
        .get(&key)
        .ok_or("missing guarantee")?;
    let book = super::aethel::release_deccp_backing(
        state,
        guarantee,
        request.operation_id,
        statement,
        cash.funding_statement,
        now,
    )?;
    state.deccp = Some(crate::state::ClearingState { book });
    state.collateral.insert(key, cash);
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

/// Prove that omitting a matured installment cannot reduce the final draw
/// and irreversibly release collateral still needed for that installment.
fn check_other_installments(
    state: &State,
    stream: &str,
    claim: &GuaranteeClaim,
    covered: &[crate::collateral::CoveredInstallment],
    now: u64,
) -> Result<(), String> {
    let book = state
        .servicing
        .books
        .get(stream)
        .ok_or("guarantee requires on-chain repayment terms")?;
    let missed = &book
        .assessment
        .as_ref()
        .ok_or("missing shortfall assessment")?
        .missed;
    let statement = claim.statement().map_err(|e| e.to_string())?;
    let mut rest = covered.iter();
    for (index, (row, cursor)) in book
        .terms
        .installments
        .iter()
        .zip(&book.cursors)
        .enumerate()
    {
        let installment = index as u64 + 1;
        if now <= row.due_at + book.terms.grace_seconds
            || missed.binary_search(&installment).is_ok()
        {
            continue;
        }
        let account = state
            .accounts
            .get(&id_key(&row.collection_handle))
            .ok_or("missing collection account")?;
        if account.sequence != cursor.sequence || account.commitment != cursor.balance {
            return Err("matured installment has unreconciled cash movements".into());
        }
        let proof = rest
            .next()
            .filter(|entry| entry.installment == installment)
            .ok_or("missing settlement proof for a matured installment outside this assessment")?;
        let remaining_due = difference(row.due_commitment, cursor.recovered)?;
        verify_amount_for_policy(
            state.deployment_crypto_policy.as_ref(),
            AmountPurpose::OtherInstallmentCovered {
                statement,
                installment,
            },
            difference(cursor.paid, remaining_due)?,
            &proof.proof,
        )?;
    }
    if rest.next().is_some() {
        return Err("unexpected covered installment".into());
    }
    Ok(())
}

pub(super) fn settle(
    state: &mut State,
    claim: &GuaranteeClaim,
    stream: &str,
    certified_note: [u8; 32],
    params: &Map<String, Value>,
    now: u64,
) -> Result<(), String> {
    let key = id_key(&claim.guarantee_id);
    let mut cash = state
        .collateral
        .get(&key)
        .ok_or("guarantee requires prefunded native cash")?
        .clone();
    let settlement: GuaranteeSettlement = domain_field(params, "settlement")?;
    let allocations: Vec<ClaimAllocation> = domain_field(params, "allocations")?;
    let limit: ClaimLimitProof = domain_field(params, "limitProof")?;
    let intent = claim_intent(claim)?;
    if settlement_digest(intent, &settlement.spend)? != claim.evidence.settlement_digest
        || claim.evidence.proof_digest != Some(settlement.spend.digest()?)
    {
        return Err("claim differs from its native settlement or recovery destination".into());
    }
    let (recovery, change) = settlement
        .spend
        .outputs
        .split_first()
        .ok_or("missing guarantor recovery note")?;
    cash.verify_recovery_output(recovery, claim.claim_amount_commitment)?;
    if change
        .iter()
        .any(|n| n.one_time == cash.recovery_slot.one_time)
    {
        return Err("change cannot reuse the guarantor's one-time key".into());
    }
    let unused = difference(cash.coverage, claim.claim_amount_commitment)?;
    check_other_installments(state, stream, claim, &settlement.other_covered, now)?;
    let policy = state.deployment_crypto_policy.clone();
    let book = state
        .servicing
        .books
        .get_mut(stream)
        .ok_or("guarantee collection requires registered on-chain repayment terms")?;
    book.allocate_claim_for_policy(
        policy.as_ref(),
        claim,
        &allocations,
        cash.coverage,
        unused,
        &limit,
    )?;
    let issuance = state
        .aethel
        .issuances
        .get(&id_key(&claim.issuance_id))
        .ok_or("missing claimed issuance")?;
    let series = state
        .aethel
        .series
        .get(&id_key(&issuance.series_id))
        .ok_or("unknown receivable series")?;
    let lock = if series.policy.allow_secondary_transfer {
        ZERO
    } else {
        issuance.series_id
    };
    let original = issuance.receivable_reference;
    if certified_note == original {
        if settlement.successor_face.is_some() {
            return Err("unexpected successor proof for the original note".into());
        }
    } else {
        if !series.policy.allow_secondary_transfer {
            return Err("this guarantee does not permit a successor note".into());
        }
        // The receivable committee certified this exact note for the same
        // issuance request, guarantee, default and payee in the signed zkPI.
        let current = state
            .notes
            .get(&id_key(&certified_note))
            .ok_or("unknown certified successor note")?;
        let successor = settlement.successor_face.as_ref().ok_or(
            "transferred guarantee requires the accepted transfer and original face value",
        )?;
        crate::note_assignment::verify_chain(
            state,
            series.receivable_asset_id,
            original,
            certified_note,
            &successor.assignments,
        )?;
        successor.verify(
            intent,
            [original, certified_note],
            [issuance.face_value_commitment, current.value_commitment],
        )?;
    }
    let asset = series.receivable_asset_id;
    let statement = claim.evidence.settlement_digest;
    settlement.spend.verify_and_apply(
        state,
        certified_note,
        asset,
        lock,
        lock,
        intent,
        now,
        statement,
    )?;
    let cursors = collection_cursors(state, &[cash.source, claim.recovery_recipient_commitment])?;
    cash.cash.settle(
        state,
        claim.recovery_recipient_commitment,
        claim.claim_amount_commitment,
        statement,
        now,
    )?;
    cash.recovery_note = Some(recovery.note_id);
    advance_cursors(state, cursors);
    state.collateral.insert(key, cash);
    Ok(())
}

pub(super) fn lock_cash(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
    now: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["request", "spend", "approval", "expectedBeforeRoot"],
    )?;
    let request: CashLock = domain_field(params, "request")?;
    let spend: ReceivableSpend = domain_field(params, "spend")?;
    let statement = request.statement(&spend)?;
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    if request.deadline < now
        || request.participant_id == Some(ZERO)
        || state
            .assets
            .get(&id_key(&request.asset_id))
            .is_none_or(|a| !a.active || a.kind != "cash")
    {
        return Err("invalid clearing cash lock or deadline".into());
    }
    let tag = request
        .participant_id
        .map(super::deccp::default_fund_lock_tag)
        .unwrap_or_else(super::deccp::capital_lock_tag);
    spend.verify_and_apply(
        state,
        request.input_note,
        request.asset_id,
        ZERO,
        tag,
        cash_lock_intent(&request)?,
        request.deadline,
        statement,
    )?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

fn verify_owner_pq_consent(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc_ledger: &crate::state::PqcLedgerState,
    source_handle: &[u8; 32],
    params: &Map<String, Value>,
    consent: &[u8],
) -> Result<(), String> {
    let pqc_required = policy.is_some_and(|p| p.mode == PqcMode::On);
    let registered_pk = pqc_ledger.owner_pq_key(source_handle);
    match (
        registered_pk,
        params.contains_key("ownerPqPublicKey"),
        params.contains_key("ownerPqSignature"),
    ) {
        (Some(expected_pk), has_pk, true) => {
            if has_pk {
                let supplied_pk: Vec<u8> = domain_field(params, "ownerPqPublicKey")?;
                if supplied_pk.as_slice() != expected_pk {
                    return Err(
                        "ownerPqPublicKey does not match the ledger-registered funding account key"
                            .to_owned(),
                    );
                }
            }
            let pq_sig: Vec<u8> = domain_field(params, "ownerPqSignature")?;
            MlDsa65Verifier
                .verify(
                    KeyPurpose::SettlementInstruction,
                    expected_pk,
                    consent,
                    &pq_sig,
                )
                .map_err(|_| {
                    "cash source owner PQ signature did not authorize this guarantee funding"
                        .to_owned()
                })
        }
        (None, _, _) if pqc_required => Err(
            "PQC-on funding requires a ledger-registered ML-DSA-65 owner key for the funding account"
                .into(),
        ),
        (Some(_), _, false) if pqc_required => Err(
            "PQC-on deployment requires ownerPqSignature under the registered funding account key"
                .into(),
        ),
        (None, false, false) => Ok(()),
        (Some(_), false, false) => Ok(()),
        _ => Err(
            "ownerPqSignature requires a ledger-registered owner key and matching ownerPqPublicKey"
                .into(),
        ),
    }
}

/// Quorum-authorized on-chain registration of a PQC account's ML-DSA-65 owner key
/// and initial salted SHA-512 balance commitment (`sequence = 0`, proved 64-bit range).
pub(super) fn register_pqc_account(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "operationId",
            "accountHandle",
            "ownerPqPublicKey",
            "initialBalanceCommitment",
            "initialBalanceProof",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let policy = state
        .deployment_crypto_policy
        .as_ref()
        .filter(|p| p.mode == PqcMode::On)
        .ok_or("registerAethelPqcAccount requires a PqcMode::On deployment")?
        .clone();
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let account_handle: [u8; 32] = domain_field(params, "accountHandle")?;
    let owner_pq_key: Vec<u8> = domain_field(params, "ownerPqPublicKey")?;
    let balance_comm: [u8; 64] = domain_field::<Vec<u8>>(params, "initialBalanceCommitment")?
        .try_into()
        .map_err(|_| "initialBalanceCommitment must be 64 bytes".to_owned())?;
    let balance_proof: Vec<u8> = domain_field(params, "initialBalanceProof")?;
    if owner_pq_key.is_empty() {
        return Err("ownerPqPublicKey cannot be empty".into());
    }
    let statement: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(b"AETHEL:REGISTER-PQC-ACCOUNT:v1")
            .chain_update(operation_id)
            .chain_update(account_handle)
            .chain_update(&owner_pq_key)
            .chain_update(balance_comm)
            .finalize()
            .into()
    };
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    if state.pqc.owner_pq_key(&account_handle).is_some()
        || state.pqc.account_balance(&account_handle).is_ok()
    {
        return Err("PQC account is already registered on this ledger".into());
    }
    verify_amount_pqc(
        &policy,
        AmountPurpose::AccountBalance {
            account: account_handle,
            sequence: 0,
        },
        HashCommitment(balance_comm),
        &balance_proof,
    )?;
    state
        .pqc
        .register_owner_pq_key(account_handle, owner_pq_key);
    state.pqc.set_account_balance(account_handle, balance_comm);
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}

/// Quorum-authorized on-chain registration of a guarantee's canonical PQC coverage commitment.
pub(super) fn register_pqc_guarantee_coverage(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "operationId",
            "guaranteeId",
            "coverageCommitment",
            "coverageProof",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let policy = state
        .deployment_crypto_policy
        .as_ref()
        .filter(|p| p.mode == PqcMode::On)
        .ok_or("registerAethelPqcGuaranteeCoverage requires a PqcMode::On deployment")?
        .clone();
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let guarantee_id: [u8; 32] = domain_field(params, "guaranteeId")?;
    let coverage_comm: [u8; 64] = domain_field::<Vec<u8>>(params, "coverageCommitment")?
        .try_into()
        .map_err(|_| "coverageCommitment must be 64 bytes".to_owned())?;
    let coverage_proof: Vec<u8> = domain_field(params, "coverageProof")?;
    let statement: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(b"AETHEL:REGISTER-PQC-GUARANTEE-COVERAGE:v1")
            .chain_update(operation_id)
            .chain_update(guarantee_id)
            .chain_update(coverage_comm)
            .finalize()
            .into()
    };
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    if state.pqc.guarantee_coverage(&guarantee_id).is_ok() {
        return Err("PQC guarantee coverage is already registered on this ledger".into());
    }
    verify_amount_pqc(
        &policy,
        AmountPurpose::GuaranteeCoverage { guarantee_id },
        HashCommitment(coverage_comm),
        &coverage_proof,
    )?;
    state
        .pqc
        .set_guarantee_coverage(guarantee_id, coverage_comm);
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}

#[allow(clippy::too_many_arguments)]
fn verify_funding_amount_proofs(
    policy: Option<&DeploymentCryptoPolicy>,
    pqc_ledger: &crate::state::PqcLedgerState,
    source_handle: &[u8; 32],
    source_sequence: u64,
    guarantee_id: &[u8; 32],
    params: &Map<String, Value>,
    statement: [u8; 32],
    remaining_balance_commitment: [u8; 32],
    coverage_commitment: [u8; 32],
) -> Result<Option<[u8; 64]>, String> {
    if let Some(active) = policy.filter(|p| p.mode == PqcMode::On) {
        let next_sequence = source_sequence
            .checked_add(1)
            .ok_or_else(|| "PQC account sequence overflow".to_owned())?;
        // Canonical ledger commitments — proposer cannot substitute arbitrary unrelated amounts.
        let ledger_before = pqc_ledger.account_balance(source_handle)?;
        let ledger_coverage = pqc_ledger.guarantee_coverage(guarantee_id)?;
        let remaining_comm: [u8; 64] = domain_field::<Vec<u8>>(params, "sourcePqcCommitment")
            .map_err(|_| "PQC-on funding requires sourcePqcCommitment".to_owned())?
            .try_into()
            .map_err(|_| "sourcePqcCommitment must be 64 bytes".to_owned())?;
        let remaining_proof: Vec<u8> = domain_field(params, "sourcePqcProof")
            .map_err(|_| "PQC-on funding requires sourcePqcProof".to_owned())?;
        let supplied_cov: [u8; 64] = domain_field::<Vec<u8>>(params, "coveragePqcCommitment")
            .map_err(|_| "PQC-on funding requires coveragePqcCommitment".to_owned())?
            .try_into()
            .map_err(|_| "coveragePqcCommitment must be 64 bytes".to_owned())?;
        if supplied_cov != ledger_coverage {
            return Err(
                "coveragePqcCommitment does not match ledger-registered guarantee coverage"
                    .to_owned(),
            );
        }
        let coverage_proof: Vec<u8> = domain_field(params, "coveragePqcProof")
            .map_err(|_| "PQC-on funding requires coveragePqcProof".to_owned())?;
        let diff_proof: Vec<u8> = domain_field(params, "fundingDifferencePqcProof")
            .map_err(|_| "PQC-on funding requires fundingDifferencePqcProof".to_owned())?;
        verify_funding_difference_pqc(
            active,
            *source_handle,
            source_sequence,
            *guarantee_id,
            HashCommitment(ledger_before),
            HashCommitment(ledger_coverage),
            HashCommitment(remaining_comm),
            &diff_proof,
        )?;
        verify_amount_pqc(
            active,
            AmountPurpose::AccountBalance {
                account: *source_handle,
                sequence: next_sequence,
            },
            HashCommitment(remaining_comm),
            &remaining_proof,
        )?;
        verify_amount_pqc(
            active,
            AmountPurpose::GuaranteeCoverage {
                guarantee_id: *guarantee_id,
            },
            HashCommitment(ledger_coverage),
            &coverage_proof,
        )?;
        return Ok(Some(remaining_comm));
    }
    verify_amount_for_policy(
        policy,
        AmountPurpose::FundingBalance { statement },
        remaining_balance_commitment,
        &domain_field::<Vec<u8>>(params, "sourceProof")?,
    )?;
    verify_amount_for_policy(
        policy,
        AmountPurpose::FundingCoverage { statement },
        coverage_commitment,
        &domain_field::<Vec<u8>>(params, "coverageProof")?,
    )?;
    Ok(None)
}

#[cfg(test)]
mod pqc_collateral_tests {
    use super::*;
    use crate::onchain_servicing::{prove_amount_pqc, prove_funding_difference_pqc};
    use crate::state::PqcLedgerState;
    use serde_json::json;
    use zkfmi_crypto::{
        backend::MlDsa65Signer, pqc_proof::AmountOpening, suite::Version, traits::Signer as _,
    };

    #[test]
    fn pqc_on_funding_binds_registered_owner_key_and_supports_sequential_fundings() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "aethel-collateral-pqc-test".to_owned(),
            mode: PqcMode::On,
        };
        let source_handle = [0x11; 32];
        let guarantee_1 = [0x22; 32];
        let guarantee_2 = [0x23; 32];
        let consent = b"aethel-guarantee-funding-consent-v1";
        let statement = [0x42; 32];

        let owner_signer = MlDsa65Signer::generate().unwrap();
        let attacker_signer = MlDsa65Signer::generate().unwrap();
        let mut pqc_ledger = PqcLedgerState::default();

        // 1. Unregistered owner key fails; arbitrary attacker key fails; registered owner key succeeds.
        let attacker_sig = attacker_signer
            .sign(KeyPurpose::SettlementInstruction, consent)
            .unwrap();
        let mut attacker_params = Map::new();
        attacker_params.insert(
            "ownerPqPublicKey".into(),
            json!(attacker_signer.public_key()),
        );
        attacker_params.insert("ownerPqSignature".into(), json!(attacker_sig));
        assert!(verify_owner_pq_consent(
            Some(&policy),
            &pqc_ledger,
            &source_handle,
            &attacker_params,
            consent,
        )
        .is_err());

        pqc_ledger.register_owner_pq_key(source_handle, owner_signer.public_key());
        assert!(verify_owner_pq_consent(
            Some(&policy),
            &pqc_ledger,
            &source_handle,
            &attacker_params,
            consent,
        )
        .is_err());
        let owner_sig = owner_signer
            .sign(KeyPurpose::SettlementInstruction, consent)
            .unwrap();
        let mut params = Map::new();
        params.insert("ownerPqPublicKey".into(), json!(owner_signer.public_key()));
        params.insert("ownerPqSignature".into(), json!(owner_sig));
        verify_owner_pq_consent(Some(&policy), &pqc_ledger, &source_handle, &params, consent)
            .unwrap();

        // 2. Funding #1 (seq 0 -> 1): 300_000 - 50_000 = 250_000.
        let bal_0 = AmountOpening::generate(300_000).unwrap();
        let cov_1 = AmountOpening::generate(50_000).unwrap();
        let bal_1_salt = zkfmi_crypto::commitment::HashOpening::generate().unwrap();
        let bal_1_for_f1 = AmountOpening::new(
            250_000,
            zkfmi_crypto::commitment::HashOpening::from_secret_bytes(*bal_1_salt.secret_bytes()),
        );
        let bal_1_for_f2 = AmountOpening::new(250_000, bal_1_salt);

        let (_, rem_1_proof) = prove_amount_pqc(
            &policy,
            AmountPurpose::AccountBalance {
                account: source_handle,
                sequence: 1,
            },
            &bal_1_for_f1,
        )
        .unwrap();
        let (_, cov_1_proof) = prove_amount_pqc(
            &policy,
            AmountPurpose::GuaranteeCoverage {
                guarantee_id: guarantee_1,
            },
            &cov_1,
        )
        .unwrap();
        let (bal_0_comm, cov_1_comm, bal_1_comm, diff_1_proof) = prove_funding_difference_pqc(
            &policy,
            source_handle,
            0,
            guarantee_1,
            bal_0,
            cov_1,
            bal_1_for_f1,
        )
        .unwrap();
        pqc_ledger.set_account_balance(source_handle, bal_0_comm.0);
        pqc_ledger.set_guarantee_coverage(guarantee_1, cov_1_comm.0);

        params.insert("sourcePqcCommitment".into(), json!(bal_1_comm.0.to_vec()));
        params.insert("sourcePqcProof".into(), json!(rem_1_proof));
        params.insert("coveragePqcCommitment".into(), json!(cov_1_comm.0.to_vec()));
        params.insert("coveragePqcProof".into(), json!(cov_1_proof));
        params.insert("fundingDifferencePqcProof".into(), json!(diff_1_proof));

        let next_bal_1 = verify_funding_amount_proofs(
            Some(&policy),
            &pqc_ledger,
            &source_handle,
            0,
            &guarantee_1,
            &params,
            statement,
            [0; 32],
            [0; 32],
        )
        .unwrap()
        .unwrap();
        assert_eq!(next_bal_1, bal_1_comm.0);
        pqc_ledger.set_account_balance(source_handle, next_bal_1);

        // 3. Funding #2 (seq 1 -> 2): chains directly off stored bal_1_comm (250_000 - 75_000 = 175_000).
        let cov_2 = AmountOpening::generate(75_000).unwrap();
        let bal_2 = AmountOpening::generate(175_000).unwrap();
        let (_, rem_2_proof) = prove_amount_pqc(
            &policy,
            AmountPurpose::AccountBalance {
                account: source_handle,
                sequence: 2,
            },
            &bal_2,
        )
        .unwrap();
        let (_, cov_2_proof) = prove_amount_pqc(
            &policy,
            AmountPurpose::GuaranteeCoverage {
                guarantee_id: guarantee_2,
            },
            &cov_2,
        )
        .unwrap();
        let (chained_bal_1_comm, cov_2_comm, bal_2_comm, diff_2_proof) =
            prove_funding_difference_pqc(
                &policy,
                source_handle,
                1,
                guarantee_2,
                bal_1_for_f2,
                cov_2,
                bal_2,
            )
            .unwrap();
        assert_eq!(chained_bal_1_comm.0, next_bal_1);
        pqc_ledger.set_guarantee_coverage(guarantee_2, cov_2_comm.0);

        let mut params_2 = Map::new();
        params_2.insert("sourcePqcCommitment".into(), json!(bal_2_comm.0.to_vec()));
        params_2.insert("sourcePqcProof".into(), json!(rem_2_proof));
        params_2.insert("coveragePqcCommitment".into(), json!(cov_2_comm.0.to_vec()));
        params_2.insert("coveragePqcProof".into(), json!(cov_2_proof));
        params_2.insert("fundingDifferencePqcProof".into(), json!(diff_2_proof));

        let next_bal_2 = verify_funding_amount_proofs(
            Some(&policy),
            &pqc_ledger,
            &source_handle,
            1,
            &guarantee_2,
            &params_2,
            [0x43; 32],
            [0; 32],
            [0; 32],
        )
        .unwrap()
        .unwrap();
        assert_eq!(next_bal_2, bal_2_comm.0);

        // 4. Replaying Funding #2 at wrong sequence fails.
        assert!(verify_funding_amount_proofs(
            Some(&policy),
            &pqc_ledger,
            &source_handle,
            0,
            &guarantee_2,
            &params_2,
            [0x43; 32],
            [0; 32],
            [0; 32],
        )
        .is_err());
    }
}
