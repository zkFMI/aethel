use super::accounts::Accounts;
use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{id, submit, wire};
use aethel_core::{ReceivableSeries, ReceivableStatus, RegisterSeries, SeriesPolicy};
use curve25519_dalek::scalar::Scalar;
use defmi::facility::{CreditFacilityGrant, CreditFacilityTransition, CreditTransitionKind};
use serde_json::{json, Value};

pub struct Facility {
    pub series_id: [u8; 32],
    pub series: RegisterSeries,
    pub series_receipt: Value,
    pub facility_id: [u8; 32],
    pub credit_hold_id: [u8; 32],
    pub coverage_blinding: Scalar,
    pub coverage_commitment: [u8; 32],
    pub grant: CreditFacilityGrant,
    pub grant_receipt: Value,
    pub hold_receipt: Value,
}

pub fn open_facility(
    net: &Network,
    registered: &Registered,
    accounts: &Accounts,
    streamed: &StreamRegistered,
) -> Facility {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        participant_id,
        ref quote_signer,
        cash_asset_id,
        receivable_asset_id,
        ..
    } = *registered;
    let Accounts { ref pedersen, .. } = *accounts;
    let StreamRegistered {
        guarantor_id,
        ref guarantor,
        stream_id,
        ..
    } = *streamed;

    let series_id = id(0x5d);
    let series = RegisterSeries {
        operation_id: id(0x5e),
        series: ReceivableSeries {
            series_id,
            aethel_domain_id: id(0x5f),
            stream_id,
            receivable_asset_id,
            issuer_participant_id: participant_id,
            policy: SeriesPolicy {
                requires_credit_decision: false,
                requires_guarantee: true,
                requires_funding_reservation: false,
                requires_confidential_subject: false,
                subject_kind: aethel_core::SubjectKind::LegalEntity,
                required_qualifications: Vec::new(),
                accepted_issuer_namespace_digest: None,
                accepted_stream_kind: None,
                allow_secondary_transfer: true,
                eligibility_policy_digest: id(0x60),
                claim_policy_digest: id(0x61),
            },
            valid_from: 1,
            maturity: 4_102_444_800,
            sequence: 0,
            status: ReceivableStatus::Active,
        },
    };
    let series_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelSeries",
        json!({"request":wire(&series)}),
        series.statement().unwrap(),
        true,
    );
    let facility_id = id(0x66);
    let credit_hold_id = id(0x67);
    let coverage_blinding = Scalar::from(68u64);
    let coverage_commitment = pedersen
        .commit(&Scalar::from(100u64), &coverage_blinding)
        .compress()
        .to_bytes();
    let zero_commitment = [0u8; 32];
    let mut grant = CreditFacilityGrant {
        operation_id: id(0x69),
        facility_id,
        guarantor_id,
        beneficiary_commitment: id(0x6a),
        rail_asset_id: cash_asset_id,
        cap_commitment: coverage_commitment,
        available_commitment: coverage_commitment,
        held_commitment: zero_commitment,
        outstanding_commitment: zero_commitment,
        collateral_commitment: id(0x6b),
        risk_policy_digest: guarantor.risk_policy_digest,
        relation_proof_digest: id(0x6c),
        valid_from: 1,
        valid_until: 4_102_444_800,
        nonce: id(0x6d),
        guarantor_signature: Vec::new(),
    };
    let pq_signer = zkfmi_crypto::test_support::entity_pq_signer(&quote_signer.to_bytes());
    grant.guarantor_signature = defmi::facility::sign_guarantor_message(
        &quote_signer,
        &pq_signer,
        &grant.guarantor_message().unwrap(),
    )
    .unwrap();
    let grant_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueCreditGrant",
        json!({"grant":{
        "operationID":hex::encode(grant.operation_id),"facilityID":hex::encode(grant.facility_id),
        "guarantorID":hex::encode(grant.guarantor_id),"beneficiaryCommitment":hex::encode(grant.beneficiary_commitment),
        "railAssetID":hex::encode(grant.rail_asset_id),"capCommitment":hex::encode(grant.cap_commitment),
        "availableCommitment":hex::encode(grant.available_commitment),"heldCommitment":hex::encode(grant.held_commitment),
        "outstandingCommitment":hex::encode(grant.outstanding_commitment),"collateralCommitment":hex::encode(grant.collateral_commitment),
        "riskPolicyDigest":hex::encode(grant.risk_policy_digest),"relationProofDigest":hex::encode(grant.relation_proof_digest),
        "validFrom":grant.valid_from,"validUntil":grant.valid_until,"nonce":hex::encode(grant.nonce),
        "guarantorSignature":hex::encode(&grant.guarantor_signature)}}),
        grant.statement().unwrap(),
        false,
    );
    let hold = CreditFacilityTransition {
        operation_id: id(0x6e),
        facility_id,
        hold_id: credit_hold_id,
        kind: CreditTransitionKind::Hold,
        query_commitment: id(0x6f),
        amount_commitment: coverage_commitment,
        consumed_commitment: zero_commitment,
        refund_commitment: zero_commitment,
        before_available_commitment: coverage_commitment,
        after_available_commitment: zero_commitment,
        before_held_commitment: zero_commitment,
        after_held_commitment: coverage_commitment,
        before_outstanding_commitment: zero_commitment,
        after_outstanding_commitment: zero_commitment,
        before_sequence: 0,
        expires_at: 4_102_444_800,
        settlement_digest: zero_commitment,
        relation_proof_digest: id(0x70),
    };
    let hold_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueCreditTransition",
        json!({"transition":{
        "operationID":hex::encode(hold.operation_id),"facilityID":hex::encode(hold.facility_id),"holdID":hex::encode(hold.hold_id),
        "kind":"hold","queryCommitment":hex::encode(hold.query_commitment),"amountCommitment":hex::encode(hold.amount_commitment),
        "consumedCommitment":hex::encode(hold.consumed_commitment),"refundCommitment":hex::encode(hold.refund_commitment),
        "beforeAvailableCommitment":hex::encode(hold.before_available_commitment),"afterAvailableCommitment":hex::encode(hold.after_available_commitment),
        "beforeHeldCommitment":hex::encode(hold.before_held_commitment),"afterHeldCommitment":hex::encode(hold.after_held_commitment),
        "beforeOutstandingCommitment":hex::encode(hold.before_outstanding_commitment),"afterOutstandingCommitment":hex::encode(hold.after_outstanding_commitment),
        "beforeSequence":hold.before_sequence,"expiresAt":hold.expires_at,"settlementDigest":hex::encode(hold.settlement_digest),
        "relationProofDigest":hex::encode(hold.relation_proof_digest)}}),
        hold.statement().unwrap(),
        false,
    );
    Facility {
        series_id,
        series,
        series_receipt,
        facility_id,
        credit_hold_id,
        coverage_blinding,
        coverage_commitment,
        grant,
        grant_receipt,
        hold_receipt,
    }
}
