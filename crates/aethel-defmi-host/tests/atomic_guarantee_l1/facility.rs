use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{id, submit, wire, Opened};
use aethel_core::{ReceivableSeries, ReceivableStatus, RegisterSeries, SeriesPolicy};
use defmi::facility::{CreditFacilityGrant, CreditFacilityTransition, CreditTransitionKind};
use serde_json::{json, Value};

/// The identifier seeds of one credit hold: the hold, the operation that
/// places it, its query commitment and its relation proof digest.
#[derive(Clone, Copy)]
pub struct HoldSeeds {
    pub hold: u8,
    pub operation: u8,
    pub query: u8,
    pub relation: u8,
}
pub const FIRST_HOLD: HoldSeeds = HoldSeeds {
    hold: 0x67,
    operation: 0x6e,
    query: 0x6f,
    relation: 0x70,
};
pub const SECOND_HOLD: HoldSeeds = HoldSeeds {
    hold: 0xa0,
    operation: 0xa1,
    query: 0xa2,
    relation: 0xa3,
};

/// Coverage the facility has set aside for one guarantee.
pub struct Hold {
    pub hold_id: [u8; 32],
    pub coverage: Opened,
    pub receipt: Value,
}

pub struct Facility {
    pub series_id: [u8; 32],
    pub series: RegisterSeries,
    pub series_receipt: Value,
    pub facility_id: [u8; 32],
    /// The facility's cap: the sum of what its holds set aside.
    pub capacity_commitment: [u8; 32],
    pub grant: CreditFacilityGrant,
    pub grant_receipt: Value,
    pub holds: Vec<Hold>,
}

/// Register the receivable series and grant the guarantor one credit facility
/// whose cap is the sum of `holds`, then place each hold in turn. Every hold
/// backs one guarantee, so a scenario with two guarantees asks for two.
pub fn open_facility(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    holds: &[(HoldSeeds, Opened)],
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
    let capacity = holds
        .iter()
        .fold(Opened::ZERO, |sum, (_, coverage)| sum.plus(*coverage));
    let capacity_commitment = capacity.commitment();
    let zero_commitment = [0u8; 32];
    let mut grant = CreditFacilityGrant {
        operation_id: id(0x69),
        facility_id,
        guarantor_id,
        beneficiary_commitment: id(0x6a),
        rail_asset_id: cash_asset_id,
        cap_commitment: capacity_commitment,
        available_commitment: capacity_commitment,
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
    // Each hold moves its coverage from what the facility has available to
    // what it holds, one facility sequence at a time.
    let mut available = capacity;
    let mut held = Opened::ZERO;
    let mut placed = Vec::with_capacity(holds.len());
    for (sequence, (seeds, coverage)) in holds.iter().enumerate() {
        let hold = CreditFacilityTransition {
            operation_id: id(seeds.operation),
            facility_id,
            hold_id: id(seeds.hold),
            kind: CreditTransitionKind::Hold,
            query_commitment: id(seeds.query),
            amount_commitment: coverage.commitment(),
            consumed_commitment: zero_commitment,
            refund_commitment: zero_commitment,
            before_available_commitment: available.commitment(),
            after_available_commitment: available.minus(*coverage).commitment(),
            before_held_commitment: held.commitment(),
            after_held_commitment: held.plus(*coverage).commitment(),
            before_outstanding_commitment: zero_commitment,
            after_outstanding_commitment: zero_commitment,
            before_sequence: sequence as u64,
            expires_at: 4_102_444_800,
            settlement_digest: zero_commitment,
            relation_proof_digest: id(seeds.relation),
        };
        let receipt = submit(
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
        available = available.minus(*coverage);
        held = held.plus(*coverage);
        placed.push(Hold {
            hold_id: hold.hold_id,
            coverage: *coverage,
            receipt,
        });
    }
    Facility {
        series_id,
        series,
        series_receipt,
        facility_id,
        capacity_commitment,
        grant,
        grant_receipt,
        holds: placed,
    }
}
