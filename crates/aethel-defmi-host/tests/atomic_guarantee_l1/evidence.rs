use super::accounts::Accounts;
use super::claim::{ClaimInputs, Installment, FIRST_CLAIM};
use super::claim_settlement::ClaimCash;
use super::draw;
use super::facility::Facility;
use super::funding::Funded;
use super::guarantee::{Cleared, Guaranteed};
use super::issuance::Issued;
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::servicing::Serviced;
use super::{rpc, Balance, Opened};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;

/// The receipts every scenario starts from: the registry and participant,
/// the two assets, the CSD and its notes, the cash accounts, and the
/// guarantor, provider and stream.
pub fn onboarding_receipts(
    registered: &Registered,
    notes: &IssuedNotes,
    accounts: &Accounts,
    streamed: &StreamRegistered,
) -> Map<String, Value> {
    let receipts = json!({
        "participantRegistry":registered.registry_receipt,"participant":registered.participant_receipt,
        "cashAsset":registered.cash_asset_receipt,"receivableAsset":registered.receivable_asset_receipt,
        "csdIssuer":notes.csd_receipt,"cashNotes":notes.cash_note_receipts,
        "capitalCashLock":notes.capital_lock_receipt,"memberCashLock":notes.member_lock_receipt,
        "receivableNotes":notes.receivable_note_receipts,
        "cashAccount":accounts.source_account_receipt,"creditorAccount":accounts.creditor_account_receipt,
        "collectionAccount":accounts.collection_account_receipt,"guarantor":streamed.guarantor_receipt,
        "aethelProvider":streamed.provider_receipt,"stream":streamed.stream_receipt,
    });
    match receipts {
        Value::Object(receipts) => receipts,
        _ => unreachable!("a JSON object literal"),
    }
}

/// Every block up to `last`, the height of the scenario's last accepted
/// transaction, must be one accepted transaction that `report` lists: the
/// heights run from 1 to `last` with none missing and none shared. So the
/// report leaves out no transaction the chain accepted on the way there, and
/// no transaction it refused on the way made a block.
///
/// This does not ask the chain how high it is. That nothing was accepted
/// after `last` is required where each scenario ends: its last reads must be
/// answered at that block, with the state root every validator answers.
pub fn require_every_block_listed(report: &Value, last: &Value) {
    fn collect(value: &Value, found: &mut BTreeMap<u64, BTreeSet<String>>) {
        match value {
            Value::Object(fields) => {
                if let (Some("accepted"), Some(height), Some(tx)) = (
                    fields.get("status").and_then(Value::as_str),
                    fields.get("height").and_then(Value::as_u64),
                    fields.get("txID").and_then(Value::as_str),
                ) {
                    found.entry(height).or_default().insert(tx.to_string());
                }
                fields.values().for_each(|field| collect(field, found));
            }
            Value::Array(items) => items.iter().for_each(|item| collect(item, found)),
            _ => {}
        }
    }
    let mut found = BTreeMap::new();
    collect(report, &mut found);
    let last = last.as_u64().expect("the last transaction has a height");
    assert_eq!(
        found.keys().copied().collect::<Vec<_>>(),
        (1..=last).collect::<Vec<_>>(),
        "every block up to the last transaction must be one the report lists"
    );
    assert!(
        found.values().all(|transactions| transactions.len() == 1),
        "each block must carry exactly one transaction: {found:?}"
    );
}

#[allow(clippy::too_many_arguments)]
pub fn draw_and_report(
    net: &Network,
    registered: &Registered,
    notes: &IssuedNotes,
    accounts: &Accounts,
    streamed: &StreamRegistered,
    facility: &Facility,
    cleared: &Cleared,
    guaranteed: &Guaranteed,
    funded: &Funded,
    issued: &Issued,
    serviced: &Serviced,
) {
    let Network {
        chain,
        peers,
        evidence_dir,
        root,
        roots,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        participant_id,
        provider_id,
        cash_asset_id,
        receivable_asset_id,
        ..
    } = *registered;
    let IssuedNotes {
        ref cash_note_fixtures,
        ref cash_ring,
        ref receivable_note_fixtures,
        ..
    } = *notes;
    let Accounts {
        ref owner_keys,
        source_handle,
        ref source_account,
        ref creditor_account,
        creditor_funds,
        ref collection_account,
        ..
    } = *accounts;
    let StreamRegistered {
        guarantor_id,
        due,
        first_receipt,
        stream_id,
        ref service_terms,
        ..
    } = *streamed;
    let Facility {
        ref series,
        series_id,
        ref series_receipt,
        ref grant_receipt,
        ref holds,
        ..
    } = *facility;
    let Cleared {
        ref clearing_setup,
        ref verifier,
        ref verifier_receipt,
        ref frost_keys,
        ref frost_public,
        ..
    } = *cleared;
    let Guaranteed {
        ref guarantee,
        coverage,
        ref guarantee_receipt,
    } = *guaranteed;
    let Funded {
        ref guarantor_recovery_wallet,
        ref recovery_slot,
        ref funding_receipt,
        source_after,
    } = *funded;
    let Issued {
        ref issuance,
        ref issuance_receipt,
        face,
        ..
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
    assert_eq!(face.value, 100);
    let shortfall = due.minus(first_receipt);

    let draw_report = draw::run(
        ClaimInputs {
            net,
            issuance: &issuance,
            guarantee: &guarantee,
            coverage,
            default_attestation: &default,
            assessment: &assessment,
            series: &series.series,
            verifier: &verifier,
            frost_keys: &frost_keys,
            frost_public: &frost_public,
            receivable_notes: &receivable_note_fixtures,
            receivable_note_index: 0,
            service_terms: &service_terms,
            installment: Installment {
                due,
                paid: first_receipt,
                recovered: Opened::ZERO,
            },
            claim: Opened::new(shortfall.value, 86),
            recipient_handle: creditor_account.handle,
            recovery_wallet: &guarantor_recovery_wallet,
            recovery_slot: &recovery_slot,
            seeds: FIRST_CLAIM,
        },
        ClaimCash {
            source_handle,
            source: source_after,
            recipient_handle: creditor_account.handle,
            recipient: Balance {
                sequence: 0,
                funds: creditor_funds,
            },
        },
        &evidence_dir,
    );
    assert_eq!(draw_report["status"], "passed");

    let mut accepted = onboarding_receipts(registered, notes, accounts, streamed);
    accepted.extend(
        [
            ("servicingTerms", json!(servicing_receipt)),
            ("settlementVerifier", json!(verifier_receipt)),
            ("aethelGuarantee", json!(guarantee_receipt)),
            ("guaranteeFunding", json!(funding_receipt)),
            ("receivableIssuance", json!(issuance_receipt)),
            ("deccpSetup", json!(clearing_setup.receipts)),
            ("creditFacility", json!(grant_receipt)),
            ("creditHold", json!(holds[0].receipt)),
            ("series", json!(series_receipt)),
            ("payment60", json!(payment_receipt)),
            ("shortfallAssessment", json!(assessment_receipt)),
            ("defaultStreamTransition", json!(transition_receipt)),
            ("defaultAttestation", json!(default_receipt)),
        ]
        .map(|(name, receipt)| (name.to_string(), receipt)),
    );
    let report = json!({
        "status":"passed", "chainID":chain, "stateRootBefore":root["stateRoot"], "peerRootsBefore":roots,
        "accepted":accepted,
        "identifiers":{"participantID":hex::encode(participant_id),"cashAssetID":hex::encode(cash_asset_id),
          "receivableAssetID":hex::encode(receivable_asset_id),"cashSourceHandle":hex::encode(source_handle),
          "guarantorID":hex::encode(guarantor_id),"providerID":hex::encode(provider_id),"streamID":hex::encode(stream_id),"seriesID":hex::encode(series_id),
          "guaranteeID":hex::encode(guarantee.guarantee_id),
          "creditorHandle":hex::encode(creditor_account.handle),"collectionHandle":hex::encode(collection_account.handle)},
        "cashCommitments":{"source":hex::encode(source_account.commitment),"creditor":hex::encode(creditor_account.commitment),"collection":hex::encode(collection_account.commitment)},
        "nextStateRoot":rpc(client,"defmivm.stateRoot",json!({}))["stateRoot"],
        "repayment":{"dueUnits":due.value,"paidUnits":first_receipt.value,"shortfallUnits":shortfall.value,"assessedAt":assessed_at},
        "suspendedParticipantPayment":suspended_payment,
        "nativeNotes":{"cashRingSize":cash_ring.len(),"receivableRingSize":receivable_note_fixtures.notes.len(),
          "cashNoteIDs":cash_note_fixtures.notes.iter().map(|note|hex::encode(note.output.note_id)).collect::<Vec<_>>(),
          "receivableNoteIDs":receivable_note_fixtures.notes.iter().map(|note|hex::encode(note.output.note_id)).collect::<Vec<_>>()},
        "draw":draw_report,
        "note":"FROST owner shares and provider signing material remain memory-only",
    });
    require_every_block_listed(&report, &draw_report["claim"]["tx"]["height"]);
    fs::write(
        evidence_dir.join("l1-setup.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();

    // Keep signers alive in memory for the follow-on funding/claim operations.
    assert!(!owner_keys.is_empty());
    assert_eq!(source_account.handle, source_handle);
}
