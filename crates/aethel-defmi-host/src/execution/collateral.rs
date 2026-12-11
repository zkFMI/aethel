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
    onchain_servicing::{verify_amount, AmountPurpose, ClaimAllocation, ClaimLimitProof},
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
    require_keys(
        params,
        &[
            "request",
            "sourceProof",
            "coverageProof",
            "ownerSignature",
            "providerSignature",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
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
    verify_amount(
        AmountPurpose::FundingBalance { statement },
        difference(request.source_before, cash.coverage)?,
        &domain_field::<Vec<u8>>(params, "sourceProof")?,
    )?;
    verify_amount(
        AmountPurpose::FundingCoverage { statement },
        cash.coverage,
        &domain_field::<Vec<u8>>(params, "coverageProof")?,
    )?;
    let cursors = collection_cursors(state, &[cash.source])?;
    cash.fund(state, request.source_before, request.source_sequence, now)?;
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
        verify_amount(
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
    let book = state
        .servicing
        .books
        .get_mut(stream)
        .ok_or("guarantee collection requires registered on-chain repayment terms")?;
    book.allocate_claim(claim, &allocations, cash.coverage, unused, &limit)?;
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
