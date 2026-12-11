use super::accounts::Accounts;
use super::facility::Facility;
use super::guarantee::Guaranteed;
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::{frost_sign, id, now, rpc, submit, threshold_range, wire};
use aethel_core::{ReceivableIssuance, SettlementEvidence};
use aethel_provider_sdk::StreamState;
use aethel_zkpi::receivable::{
    digest_for as receivable_digest, eligibility_relation_digest, ProviderReference,
    ReceivableExecutionContext, ReceivableInstruction, ReceivableOperation,
    ELIGIBILITY_REMAINING_CONTEXT,
};
use aethel_zkpi::{
    receivable_wire, Bounds, PartialInstruction, AMOUNT_RANGE_CONTEXT, DEFAULT_DOMAIN,
    PRICE_RANGE_CONTEXT,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub struct Issued {
    pub issuance: ReceivableIssuance,
    pub issuance_receipt: Value,
    pub face_value: u64,
}

pub fn issue_receivable(
    net: &Network,
    notes: &IssuedNotes,
    accounts: &Accounts,
    streamed: &StreamRegistered,
    facility: &Facility,
    guaranteed: &Guaranteed,
) -> Issued {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let IssuedNotes {
        ref receivable_note_fixtures,
        ..
    } = *notes;
    let Accounts { ref pedersen, .. } = *accounts;
    let StreamRegistered {
        due_blinding,
        stream_id,
        ..
    } = *streamed;
    let Facility {
        ref series,
        series_id,
        coverage_blinding,
        coverage_commitment,
        ..
    } = *facility;
    let Guaranteed {
        ref verifier,
        ref guarantee,
        ref frost_keys,
        ref frost_public,
        ..
    } = *guaranteed;

    let issued_note = &receivable_note_fixtures.notes[0];
    let face_value = issued_note.opening.value;
    let face_blinding = issued_note.opening.blinding;
    let face_commitment =
        curve25519_dalek::ristretto::CompressedRistretto(issued_note.output.value_commitment)
            .decompress()
            .unwrap();
    assert_eq!(
        pedersen
            .commit(&Scalar::from(face_value), &face_blinding)
            .compress()
            .to_bytes(),
        issued_note.output.value_commitment,
        "CSD note opening must match its committed face value"
    );
    let issue_stream_head = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"streamHead","streamID":hex::encode(stream_id)}),
    );
    let issue_stream: StreamState =
        serde_json::from_value(issue_stream_head["result"]["stream"].clone()).unwrap();
    let issue_stream_root = issue_stream.root().unwrap();
    assert_eq!(
        issue_stream_head["result"]["streamRoot"],
        hex::encode(issue_stream_root)
    );
    let after_issue_stream = issue_stream
        .valid_issuance_successor(issued_note.output.value_commitment)
        .unwrap();
    let eligibility_remaining = threshold_range(
        &pedersen,
        0,
        due_blinding - face_blinding,
        verifier.amount_bits as usize,
        ELIGIBILITY_REMAINING_CONTEXT,
    );
    let relation_proof_digest = eligibility_relation_digest(&eligibility_remaining);
    let amount_range = threshold_range(
        &pedersen,
        face_value,
        face_blinding,
        verifier.amount_bits as usize,
        AMOUNT_RANGE_CONTEXT,
    );
    let price_range = threshold_range(
        &pedersen,
        100,
        coverage_blinding,
        verifier.price_bits as usize,
        PRICE_RANGE_CONTEXT,
    );
    let payer_handle = RistrettoPoint::mul_base(&Scalar::from(0x80u64));
    let note_owner_handle = issued_note.wallet.address.spend;
    let partial = PartialInstruction::from_threshold_ranges(
        &pedersen,
        &Bounds {
            amount_bits: verifier.amount_bits as usize,
            price_bits: verifier.price_bits as usize,
            max_horizon: verifier.max_horizon,
        },
        face_commitment,
        curve25519_dalek::ristretto::CompressedRistretto(coverage_commitment)
            .decompress()
            .unwrap(),
        pedersen.commit(&Scalar::from(3u64), &Scalar::from(0x81u64)),
        amount_range,
        price_range,
        payer_handle,
        note_owner_handle,
        now() + 500,
        id(0x82),
        relation_proof_digest,
    )
    .unwrap();
    let partial_digest = partial.digest_for(DEFAULT_DOMAIN);
    let base_instruction = partial.sealed_hybrid(
        frost_sign(&frost_keys, &frost_public, &partial_digest),
        zkfmi_crypto::test_support::approve(&verifier.pq_committee, &partial_digest, 100),
    );
    let issuance = ReceivableIssuance {
        operation_id: id(0x83),
        issuance_id: id(0x84),
        request_id: guarantee.request_id,
        series_id,
        receivable_reference: issued_note.output.note_id,
        owner_commitment: note_owner_handle.compress().to_bytes(),
        face_value_commitment: issued_note.output.value_commitment,
        before_stream_state_version: issue_stream.version,
        before_stream_state_root: issue_stream_root,
        after_pledged_commitment: after_issue_stream.pledged_commitment,
        allocation_nullifier: id(0x85),
        credit_decision_id: None,
        guarantee_id: Some(guarantee.guarantee_id),
        funding_quote_id: None,
        evidence: SettlementEvidence {
            rail_id: aethel_defmi_host::defmi_rail_id(),
            instruction_digest: [0; 32],
            settlement_digest: [0; 32],
            proof_digest: Some(relation_proof_digest),
        },
        issued_at: now(),
    };
    let context = ReceivableExecutionContext {
        operation: ReceivableOperation::Issue,
        venue_id: verifier.venue_id,
        defmi_id: verifier.defmi_id,
        verifier_epoch: verifier.epoch,
        aethel_domain_id: series.series.aethel_domain_id,
        request_id: issuance.request_id,
        action_id: issuance.issuance_id,
        series_id,
        stream_id,
        stream_state_version: issue_stream.version,
        before_stream_state_root: issue_stream_root,
        after_stream_state_root: after_issue_stream.root().unwrap(),
        eligible_commitment: issue_stream.eligible_commitment,
        before_pledged_commitment: issue_stream.pledged_commitment,
        after_pledged_commitment: after_issue_stream.pledged_commitment,
        receivable_note_id: issued_note.output.note_id,
        settlement_asset_id: issue_stream.settlement_asset_id,
        credit: ProviderReference::absent(),
        guarantee: ProviderReference {
            artifact_id: guarantee.guarantee_id,
            provider_id: guarantee.provider_id,
            backing_id: guarantee.backing.hold_id,
        },
        funding: ProviderReference::absent(),
        policy_digest: series.series.policy.eligibility_policy_digest,
        relation_proof_digest,
        operation_nullifier: issuance.allocation_nullifier,
        before_aethel_root: hex::decode(issue_stream_head["result"]["bookRoot"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let authorization_digest =
        receivable_digest(&base_instruction, &context, DEFAULT_DOMAIN).unwrap();
    let zkpi = receivable_wire::encode(&ReceivableInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &verifier.pq_committee,
            &authorization_digest,
            100,
        )),
        instruction: base_instruction,
        context,
        eligibility_remaining: Some(eligibility_remaining),
        authorization: frost_sign(&frost_keys, &frost_public, &authorization_digest),
    });
    let zkpi_digest: [u8; 32] = Sha256::digest(&zkpi).into();
    let mut issuance = issuance;
    issuance.evidence.instruction_digest = zkpi_digest;
    issuance.evidence.settlement_digest = zkpi_digest;
    let issuance_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelReceivable",
        json!({"request":wire(&issuance),"zkpi":BASE64.encode(&zkpi)}),
        issuance.statement().unwrap(),
        true,
    );
    Issued {
        issuance,
        issuance_receipt,
        face_value,
    }
}
