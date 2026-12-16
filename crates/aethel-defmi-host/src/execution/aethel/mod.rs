//! Avalanche consensus adapter for Aethel's streaming-receivable state.
//!
//! Aethel owns the semantic state machine. DeFMI remains authoritative for
//! participant identity, notes, guarantee facilities, holds, cash reserves,
//! and settlement. This adapter is the only place where both books are joined.

use aethel_core::{
    CreditDecision, DefaultAttestation, FundingQuote, GuaranteeClaim, GuaranteeCommitment,
    GuaranteeRelease, LossLayer, ProviderCapability, ProviderDefinition, ReceivableIssuance,
    RegisterProvider, RegisterSeries, RegisterStream, RotateProviderKey, SetProviderStatus,
    StreamTransition,
};
use aethel_deccp::{
    AethelDeCcpAdapter, AethelGuaranteeBinding, AethelGuaranteeClaim, AethelGuaranteeOffer,
    AethelGuaranteeRelease, AethelLossLayer,
};
use aethel_dekyx::{DeKyxQualification, PublishCredentialStatus, RegisterCredentialIssuer};
use dekyx_core::AnonymousPresentation;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use deccp_core::{ClearingBook, DefmiSettlementReceipt};
use defmi::{
    facility::{QuorumAuthorizer, ZERO},
    participant::{ParticipantRole, ParticipantStatus},
};
use serde::de::DeserializeOwned;
use serde_json::{Map, Number, Value};

use crate::rail::{defmi_rail_id, DefmiRail, DefmiWitness};
use crate::state::{id_key, ClearingState, State};

use super::deccp::{clearing_book, next_facility_state, FacilityTransition, VmDefmiPort};
use super::{authorize, require_keys};

pub(super) fn register_provider(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: RegisterProvider = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_identity(state, &request)?;
    state
        .aethel
        .register_provider(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn register_stream(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: RegisterStream = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    require_active_asset(
        state,
        request.state.settlement_asset_id,
        "stream settlement asset",
    )?;
    if state
        .assets
        .get(&id_key(&request.state.settlement_asset_id))
        .is_none_or(|asset| asset.kind != "cash")
    {
        return Err("Aethel stream settlement asset must use a DeFMI cash rail".into());
    }
    validate_provider_runtime(
        state,
        request.attestor_provider_id,
        ProviderCapability::StreamAttestor,
        timestamp,
    )?;
    state
        .aethel
        .register_stream(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn transition_stream(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: StreamTransition = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.attestor_provider_id,
        ProviderCapability::StreamAttestor,
        timestamp,
    )?;
    if request.after_state.status == aethel_core::StreamStatus::Defaulted {
        if let Some(proven) = state
            .servicing
            .current_assessment(state, request.after_state.stream_id)?
        {
            if request.source_evidence_digest != proven.event_digest
                || request.after_state.as_of < proven.evaluated_at
            {
                return Err(
                    "default transition does not name the current on-chain shortfall".into(),
                );
            }
        }
    }
    state
        .aethel
        .transition_stream(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn register_series(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: RegisterSeries = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    require_active_asset(
        state,
        request.series.receivable_asset_id,
        "receivable note asset",
    )?;
    require_active_participant(state, request.series.issuer_participant_id)?;
    state
        .aethel
        .register_series(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn record_credit_decision(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_aethel_artifact_keys(params)?;
    let request: CreditDecision = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::CreditAssessor,
        timestamp,
    )?;
    if let Some(presentation) = confidential_subject_proof(params)? {
        let (_, aethel, _, dekyx) = state.split();
        aethel
            .record_confidential_credit_decision(
                &*dekyx,
                DeKyxQualification::issuer_provider_of(&presentation),
                &presentation,
                request.clone(),
                timestamp,
            )
            .map_err(|error| error.to_string())?;
    } else {
        state
            .aethel
            .record_credit_decision(request.clone(), timestamp)
            .map_err(|error| error.to_string())?;
    }
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn record_guarantee(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_aethel_artifact_keys(params)?;
    let request: GuaranteeCommitment = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::Guarantor,
        timestamp,
    )?;
    // DeCCP reserves the hidden capacity first, on a copy of the book, so a
    // guarantee Aethel would accept but DeCCP would not never touches state.
    let mut book = clearing_book(state)?.clone();
    let offer = deccp_offer(state, &book, &request)?;
    AethelDeCcpAdapter::reserve(&mut book, offer, &VmDefmiPort { state }, timestamp)
        .map_err(|error| format!("DeCCP refused the guarantee reservation: {error}"))?;
    let presentation = confidential_subject_proof(params)?;
    let (ledger, aethel, _, dekyx) = state.split();
    let rail = DefmiRail { ledger };
    if let Some(presentation) = presentation {
        aethel
            .record_confidential_guarantee(
                &*dekyx,
                &rail,
                DeKyxQualification::issuer_provider_of(&presentation),
                &presentation,
                request.clone(),
                timestamp,
            )
            .map_err(|error| error.to_string())?;
    } else {
        aethel
            .record_guarantee(&rail, request.clone(), timestamp)
            .map_err(|error| error.to_string())?;
    }
    state.deccp = Some(ClearingState { book });
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

/// The guarantor withdraws an unbound guarantee. DeFMI must already have
/// released the backing hold; DeCCP returns the hidden capacity through that
/// receipt; Aethel then marks the commitment released.
pub(super) fn release_guarantee(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: GuaranteeRelease = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::Guarantor,
        timestamp,
    )?;
    let guarantee = state
        .aethel
        .guarantees
        .get(&id_key(&request.guarantee_id))
        .ok_or_else(|| "Aethel release names an unknown guarantee".to_string())?
        .clone();
    let book = release_deccp_backing(
        state,
        &guarantee,
        request.operation_id,
        request.evidence.settlement_digest,
        request.evidence.proof_digest.unwrap_or(ZERO),
        timestamp,
    )?;
    let (ledger, aethel, deccp, _) = state.split();
    aethel
        .release_guarantee(
            &DefmiRail { ledger },
            request.clone(),
            &DefmiWitness::Release,
            timestamp,
        )
        .map_err(|error| error.to_string())?;
    *deccp = Some(ClearingState { book });
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn release_deccp_backing(
    state: &State,
    guarantee: &GuaranteeCommitment,
    operation_id: [u8; 32],
    settlement_digest: [u8; 32],
    proof_digest: [u8; 32],
    timestamp: u64,
) -> Result<ClearingBook, String> {
    let hold = state
        .credit_holds
        .get(&id_key(&guarantee.backing.hold_id))
        .ok_or_else(|| "Aethel release guarantee hold is absent".to_string())?;
    let mut book = clearing_book(state)?.clone();
    let binding = deccp_binding(&book, guarantee)?;
    if book
        .confidential_guarantee_hold(&guarantee.guarantee_id)
        .is_some_and(|hold| {
            hold.status == deccp_core::GuaranteeHoldStatus::Released
                && hold.defmi_settlement_receipt == Some(settlement_digest)
        })
    {
        return Ok(book);
    }
    let facility = book
        .confidential_guarantee_facility(&binding.deccp_facility_id)
        .ok_or_else(|| "DeCCP facility for the guarantee is absent".to_string())?;
    let mut release = AethelGuaranteeRelease {
        operation_id,
        deccp_expected_sequence: facility.sequence,
        deccp_expected_state_digest: facility.latest_facility_state_digest,
        deccp_after_state_digest: next_facility_state(
            facility.latest_facility_state_digest,
            FacilityTransition::Release,
            guarantee.backing.hold_id,
            guarantee.coverage_commitment,
            hold.updated_sequence,
        ),
        transition_proof_digest: proof_digest,
        receipt: DefmiSettlementReceipt {
            receipt_digest: settlement_digest,
            context_digest: ZERO,
            finalized_at: timestamp,
        },
    };
    release.receipt.context_digest = AethelDeCcpAdapter::release_context(&binding, &release);
    AethelDeCcpAdapter::release(
        &mut book,
        &binding,
        release,
        &VmDefmiPort { state },
        timestamp,
    )
    .map_err(|error| format!("DeCCP refused the guarantee release: {error}"))?;
    Ok(book)
}

/// Moves an Aethel provider to its next artifact key. The next key must be
/// the key the DeFMI participant registry already holds for the provider's
/// participant, so the rotation is authorized by that registry's admin key
/// (and the VM committee), not by the key being retired. A provider that
/// guarantees keeps its DeFMI guarantor record, which was bound to the
/// registration key and does not rotate.
pub(super) fn rotate_provider_key(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: RotateProviderKey = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    let provider = state
        .aethel
        .provider(&request.provider_id)
        .map_err(|error| error.to_string())?;
    let participant = require_active_participant(state, provider.participant_id)?;
    if timestamp < participant.valid_from
        || timestamp > participant.valid_until
        || participant.keys.quote.public_key != request.next_public_key
        || request.next_artifact_key.pq_public_key()
            != Some(participant.keys.quote.pq_public_key.as_slice())
    {
        return Err(
            "Aethel provider key rotation must install the participant's current quote key".into(),
        );
    }
    state
        .aethel
        .rotate_provider_key(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

/// Suspends, reinstates, or revokes an Aethel provider by quorum decision.
pub(super) fn set_provider_status(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: SetProviderStatus = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    state
        .aethel
        .set_provider_status(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

/// A credential-issuer provider vouches for a DeKYX issuer key epoch, or
/// rotates it. The DeKYX key is independent of the provider's quote key; the
/// provider signs the registration, DeKYX validates the definition.
pub(super) fn register_credential_issuer(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: RegisterCredentialIssuer = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::CredentialIssuer,
        timestamp,
    )?;
    let (_, aethel, _, dekyx) = state.split();
    dekyx
        .register_credential_issuer(&*aethel, request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

/// Publishes an issuer-signed DeKYX revocation status list. Authenticity is
/// the DeKYX issuer key's; the VM adds quorum ordering and replay protection.
pub(super) fn publish_credential_status(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: PublishCredentialStatus = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    state
        .dekyx
        .publish_credential_status(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn record_funding_quote(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: FundingQuote = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::LiquidityProvider,
        timestamp,
    )?;
    let (ledger, aethel, _, _) = state.split();
    aethel
        .record_funding_quote(&DefmiRail { ledger }, request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn issue_receivable(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["request", "zkpi", "approval", "expectedBeforeRoot"],
    )?;
    let request: ReceivableIssuance = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_issuance_provider_status(state, &request, timestamp)?;
    let raw = base64_field(params, "zkpi")?;
    let instruction = DefmiRail { ledger: state }.verify_instruction(&raw, timestamp)?;
    let clearing = match request.guarantee_id {
        Some(guarantee_id) => {
            let guarantee = state
                .aethel
                .guarantees
                .get(&id_key(&guarantee_id))
                .ok_or_else(|| "Aethel issuance names an unknown guarantee".to_string())?;
            let series = state
                .aethel
                .series
                .get(&id_key(&request.series_id))
                .ok_or("unknown receivable series")?;
            if state.servicing.required
                || state
                    .servicing
                    .books
                    .contains_key(&id_key(&series.stream_id))
            {
                let funded = state
                    .collateral
                    .get(&id_key(&guarantee_id))
                    .ok_or("guaranteed issuance requires its native cash backing")?;
                if funded.draw.is_some() {
                    return Err("guarantee backing was already used".into());
                }
            }
            let mut book = clearing_book(state)?.clone();
            let binding = deccp_binding(&book, guarantee)?;
            AethelDeCcpAdapter::bind_issuance(
                &mut book,
                request.operation_id,
                &binding,
                request.issuance_id,
                timestamp,
            )
            .map_err(|error| format!("DeCCP refused to bind the guarantee: {error}"))?;
            Some(ClearingState { book })
        }
        None => None,
    };
    let (ledger, aethel, deccp, _) = state.split();
    aethel
        .issue_receivable(
            &DefmiRail { ledger },
            request.clone(),
            &DefmiWitness::Instruction(Box::new(instruction)),
            timestamp,
        )
        .map_err(|error| error.to_string())?;
    if clearing.is_some() {
        *deccp = clearing;
    }
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

pub(super) fn record_default(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
    let request: DefaultAttestation = domain_field(params, "request")?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    validate_provider_runtime(
        state,
        request.provider_id,
        ProviderCapability::Servicer,
        timestamp,
    )?;
    require_current_shortfall(state, &request)?;
    state
        .aethel
        .record_default(request.clone(), timestamp)
        .map_err(|error| error.to_string())?;
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

fn require_current_shortfall(
    state: &State,
    attestation: &DefaultAttestation,
) -> Result<(), String> {
    if let Some(proven) = state
        .servicing
        .current_assessment(state, attestation.stream_id)?
    {
        if attestation.event_digest != proven.event_digest
            || attestation.reason_digest != proven.reason_digest
            || attestation.observed_at < proven.evaluated_at
        {
            return Err("default attestation does not name the current on-chain shortfall".into());
        }
    }
    Ok(())
}

pub(super) fn claim_guarantee(
    state: &mut State,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    let request: GuaranteeClaim = domain_field(params, "request")?;
    let attestation = state
        .aethel
        .default_attestations
        .get(&id_key(&request.default_attestation_id))
        .ok_or("claim references an unknown default attestation")?;
    require_current_shortfall(state, attestation)?;
    let stream = id_key(&attestation.stream_id);
    require_keys(
        params,
        &[
            "request",
            "zkpi",
            "allocations",
            "limitProof",
            "settlement",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let statement = request.statement().map_err(|error| error.to_string())?;
    authorize(state, params, statement, authorizer)?;
    ensure_global_operation_unused(state, request.operation_id)?;
    let raw = base64_field(params, "zkpi")?;
    let instruction = DefmiRail { ledger: state }.verify_instruction(&raw, timestamp)?;
    super::collateral::settle(
        state,
        &request,
        &stream,
        instruction.context.receivable_note_id,
        params,
        timestamp,
    )?;
    let book = consume_deccp_guarantee(state, &request, timestamp)?;
    let funding = state
        .collateral
        .get(&id_key(&request.guarantee_id))
        .ok_or("missing settled native cash")?;
    let witness = DefmiWitness::FundedClaim(crate::rail::FundedClaimWitness::new(
        instruction,
        funding.cash.clone(),
    ));
    let (ledger, aethel, deccp, _) = state.split();
    aethel
        .claim_guarantee(&DefmiRail { ledger }, request.clone(), &witness, timestamp)
        .map_err(|error| error.to_string())?;
    *deccp = Some(ClearingState { book });
    record_global_operation(state, request.operation_id, statement);
    Ok(statement)
}

mod helpers;
pub(crate) use helpers::current_provider;
use helpers::{
    base64_field, confidential_subject_proof, consume_deccp_guarantee, deccp_binding, deccp_offer,
    require_active_asset, require_active_participant, require_aethel_artifact_keys,
    validate_issuance_provider_status, validate_provider_identity,
};
pub(in crate::execution) use helpers::{
    domain_field, ensure_global_operation_unused, record_global_operation,
    validate_provider_runtime,
};
