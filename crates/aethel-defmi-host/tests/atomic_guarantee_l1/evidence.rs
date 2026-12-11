use super::accounts::Accounts;
use super::draw;
use super::facility::Facility;
use super::funding::Funded;
use super::guarantee::Guaranteed;
use super::issuance::Issued;
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::rpc;
use super::servicing::Serviced;
use curve25519_dalek::scalar::Scalar;
use serde_json::json;
use std::fs;

pub fn draw_and_report(
    net: &Network,
    registered: &Registered,
    notes: &IssuedNotes,
    accounts: &Accounts,
    streamed: &StreamRegistered,
    facility: &Facility,
    guaranteed: &Guaranteed,
    funded: &Funded,
    issued: &Issued,
    serviced: &Serviced,
) {
    let Network {
        chain,
        peers,
        keys,
        authorizer,
        evidence_dir,
        root,
        roots,
    } = net;
    let client = &peers[0];
    let Registered {
        participant_id,
        provider_id,
        cash_asset_id,
        receivable_asset_id,
        ref registry_receipt,
        ref participant_receipt,
        ref cash_asset_receipt,
        ref receivable_asset_receipt,
        ..
    } = *registered;
    let IssuedNotes {
        ref csd_receipt,
        ref cash_note_fixtures,
        ref cash_note_receipts,
        ref cash_ring,
        ref capital_lock_receipt,
        ref member_lock_receipt,
        ref receivable_note_fixtures,
        ref receivable_note_receipts,
        ..
    } = *notes;
    let Accounts {
        ref owner_keys,
        source_handle,
        ref source_account,
        ref creditor_account,
        ref collection_account,
        ref source_account_receipt,
        ref creditor_account_receipt,
        ref collection_account_receipt,
        ..
    } = *accounts;
    let StreamRegistered {
        guarantor_id,
        due_blinding,
        paid_blinding,
        stream_id,
        ref service_terms,
        ref guarantor_receipt,
        ref provider_receipt,
        ref stream_receipt,
        ..
    } = *streamed;
    let Facility {
        ref series,
        series_id,
        coverage_blinding,
        ref series_receipt,
        ref grant_receipt,
        ref hold_receipt,
        ..
    } = *facility;
    let Guaranteed {
        ref clearing_setup,
        ref verifier,
        ref verifier_receipt,
        ref frost_keys,
        ref frost_public,
        ref guarantee,
        ref guarantee_receipt,
        ..
    } = *guaranteed;
    let Funded {
        ref guarantor_recovery_wallet,
        ref recovery_slot,
        ref funding_receipt,
    } = *funded;
    let Issued {
        ref issuance,
        ref issuance_receipt,
        face_value,
    } = *issued;
    let Serviced {
        ref servicing_receipt,
        ref suspended_payment,
        ref payment_receipt,
        ref assessment_receipt,
        ref assessment,
        assessed_at,
        ref transition_receipt,
        ref default,
        ref default_receipt,
    } = *serviced;

    let draw_report = draw::run(draw::DrawInputs {
        peers: &peers,
        authorizer: &authorizer,
        governance_signers: &keys,
        issuance: &issuance,
        guarantee: &guarantee,
        default_attestation: &default,
        series: &series.series,
        verifier: &verifier,
        frost_keys: &frost_keys,
        frost_public: &frost_public,
        receivable_notes: &receivable_note_fixtures,
        receivable_note_index: 0,
        service_terms: &service_terms,
        assessment: &assessment,
        source_handle,
        recipient_handle: creditor_account.handle,
        source_account: &source_account,
        recipient_account: &creditor_account,
        face_value,
        claim_value: 40,
        claim_blinding: Scalar::from(86u64),
        due_blinding,
        paid_blinding,
        coverage_blinding,
        recovery_wallet: &guarantor_recovery_wallet,
        recovery_slot: &recovery_slot,
        evidence_dir: &evidence_dir,
    });
    assert_eq!(draw_report["status"], "passed");

    let report = json!({
        "status":"passed", "chainID":chain, "stateRootBefore":root["stateRoot"], "peerRootsBefore":roots,
        "accepted":{"participantRegistry":registry_receipt,"participant":participant_receipt,
          "cashAsset":cash_asset_receipt,"receivableAsset":receivable_asset_receipt,
          "csdIssuer":csd_receipt,"cashNotes":cash_note_receipts,"capitalCashLock":capital_lock_receipt,
          "memberCashLock":member_lock_receipt,"receivableNotes":receivable_note_receipts,
          "cashAccount":source_account_receipt,"creditorAccount":creditor_account_receipt,
          "collectionAccount":collection_account_receipt,"guarantor":guarantor_receipt,
          "aethelProvider":provider_receipt,"stream":stream_receipt,"servicingTerms":servicing_receipt,
          "settlementVerifier":verifier_receipt,"aethelGuarantee":guarantee_receipt,
          "guaranteeFunding":funding_receipt,"receivableIssuance":issuance_receipt,
          "deccpSetup":clearing_setup.receipts,
          "creditFacility":grant_receipt,"creditHold":hold_receipt,
          "series":series_receipt,"payment60":payment_receipt,"shortfallAssessment":assessment_receipt,
          "defaultStreamTransition":transition_receipt,"defaultAttestation":default_receipt},
        "identifiers":{"participantID":hex::encode(participant_id),"cashAssetID":hex::encode(cash_asset_id),
          "receivableAssetID":hex::encode(receivable_asset_id),"cashSourceHandle":hex::encode(source_handle),
          "guarantorID":hex::encode(guarantor_id),"providerID":hex::encode(provider_id),"streamID":hex::encode(stream_id),"seriesID":hex::encode(series_id),
          "creditorHandle":hex::encode(creditor_account.handle),"collectionHandle":hex::encode(collection_account.handle)},
        "cashCommitments":{"source":hex::encode(source_account.commitment),"creditor":hex::encode(creditor_account.commitment),"collection":hex::encode(collection_account.commitment)},
        "nextStateRoot":rpc(client,"defmivm.stateRoot",json!({}))["stateRoot"],
        "repayment":{"dueUnits":100,"paidUnits":60,"shortfallUnits":40,"assessedAt":assessed_at},
        "suspendedParticipantPayment":suspended_payment,
        "nativeNotes":{"cashRingSize":cash_ring.len(),"receivableRingSize":receivable_note_fixtures.notes.len(),
          "cashNoteIDs":cash_note_fixtures.notes.iter().map(|note|hex::encode(note.output.note_id)).collect::<Vec<_>>(),
          "receivableNoteIDs":receivable_note_fixtures.notes.iter().map(|note|hex::encode(note.output.note_id)).collect::<Vec<_>>()},
        "draw":draw_report,
        "note":"FROST owner shares and provider signing material remain memory-only",
    });
    fs::write(
        evidence_dir.join("l1-setup.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();

    // Keep signers alive in memory for the follow-on funding/claim operations.
    assert!(!owner_keys.is_empty());
    assert_eq!(source_account.handle, source_handle);
}
