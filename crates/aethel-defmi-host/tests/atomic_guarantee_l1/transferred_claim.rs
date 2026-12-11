//! A guarantee drawn by the holder a receivable was transferred to.
//!
//! One installment of 100 is due, and one receivable of 100 is issued against
//! it under a guarantee that covers 100, in a series that permits secondary
//! transfer. The holder the receivable was issued to passes the whole note to
//! another holder with an ordinary note settlement. The creditor reports 60
//! received before the due date; after it the shortfall of 40 is proven, the
//! stream defaults and the default is attested.
//!
//! The issuance names the note it was made for, and that note is spent. The
//! scenario requires every validator to refuse a claim of 40 from the former
//! holder with the issued note; one from the new holder that does not say how
//! its note comes from the issued one; one from the holder of another note of
//! the same asset and face value that presents the new holder's transfer as
//! its own; and one from the new holder whose proof of the face value was
//! made for another claim. The draw it requires the chain to accept is the
//! new holder's, offered with the transfer and a proof, made for that claim,
//! that its note carries the issued face value. The 40 is paid into the new
//! holder's account, and the creditor's account does not move.

use super::accounts::{open_account, Accounts};
use super::claim::{self, ClaimInputs, ClaimSeeds, Holding, Installment, FIRST_CLAIM};
use super::claim_settlement::{self, draw_report, ClaimCash, EMPTIED_ESCROW};
use super::evidence::{onboarding_receipts, require_every_block_listed};
use super::facility;
use super::final_books::{self, Books, Drawn};
use super::funding;
use super::guarantee;
use super::issuance;
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::note_transfer;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::servicing;
use super::{id, require_refusal, Balance, Opened};
use defmi::facility::AccountOpening;
use defmi::notes::Wallet;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::fs;

/// The ledger's answer to a spend of a note whose serial an earlier spend
/// recorded.
const SPENT_NOTE_REFUSAL: &str = "receivable spend serial was already used";
/// The ledger's answer to a claim on a note other than the issued one that
/// does not say how the note comes from it.
const MISSING_TRANSFER_REFUSAL: &str =
    "transferred guarantee requires the accepted transfer and original face value";
/// The ledger's answer to a claim whose transfers start at the issued note
/// and end at a note other than the one the claim spends.
const ANOTHER_HOLDERS_TRANSFER_REFUSAL: &str = "guaranteed note does not lead to the holder's note";

/// The ledger's answer to a claim whose transfers do lead to its note, and
/// whose proof that the note carries the issued face value does not verify
/// for this claim and these two notes.
const FACE_PROOF_REFUSAL: &str = "successor note does not carry the issued face value";

/// The former holder's claim on the note it transferred.
const FORMER_HOLDER_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xf0,
    operation: 0xf1,
    instruction: 0xf2,
};
/// The new holder's claim without the record of its transfer.
const UNLINKED_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xf3,
    operation: 0xf4,
    instruction: 0xf5,
};
/// The claim on another note under the new holder's transfer.
const OTHER_NOTE_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xf6,
    operation: 0xf7,
    instruction: 0xf8,
};

/// The new holder's claim that carries a face proof made for another claim,
/// and the claim, never offered, that the proof was made for.
const REPLAYED_PROOF_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xf9,
    operation: 0xfa,
    instruction: 0xfb,
};
const PROOF_DONOR_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xfc,
    operation: 0xfd,
    instruction: 0xfe,
};

/// A refused claim as the report carries it.
fn refused(claim: &claim::PreparedClaim, refusal: Value) -> Value {
    json!({
        "units":claim.amount.value,
        "claimID":hex::encode(claim.claim.claim_id),
        "receivableNoteID":hex::encode(claim.receivable_note_id),
        "carriesTransferRecord":claim.settlement.successor_face.is_some(),
        "refusal":refusal,
    })
}

pub fn run(
    net: &Network,
    registered: &Registered,
    notes: &IssuedNotes,
    accounts: &Accounts,
    streamed: &StreamRegistered,
) {
    let peers = &net.peers;
    let due = streamed.due;
    let reported = streamed.first_receipt;
    let coverage = Opened::new(100, 68);

    // One guarantee covering the whole installment, funded from the
    // guarantor's account, and the receivable it backs.
    let facility = facility::open_facility(
        net,
        registered,
        streamed,
        &[(facility::FIRST_HOLD, coverage)],
    );
    assert!(
        facility.series.series.policy.allow_secondary_transfer,
        "the scenario needs a series whose receivables may change hands"
    );
    let cleared = guarantee::clear_facility(net, registered, notes, streamed, &facility);
    let terms_receipt = servicing::register_terms(net, streamed, &cleared);
    let guaranteed = guarantee::record_guarantee(
        net,
        registered,
        streamed,
        &facility,
        &facility.holds[0],
        guarantee::FIRST_GUARANTEE,
    );
    let funded = funding::fund_guarantee(
        net,
        registered,
        accounts,
        streamed,
        &guaranteed,
        Balance {
            sequence: 0,
            funds: accounts.source_funds,
        },
        0x7f,
    );
    let issued = issuance::issue_receivable(
        net,
        notes,
        accounts,
        streamed,
        &facility,
        &cleared,
        &guaranteed,
        0,
        Opened::ZERO,
        issuance::FIRST_ISSUANCE,
    );
    // The scenario's own arithmetic, not a reading of the chain: the one
    // receivable is the whole installment.
    assert_eq!(
        due.minus(issued.pledged).value,
        0,
        "the scenario's receivable must pledge the whole amount due"
    );

    // The new holder: a wallet of its own and a cash account under it. Then
    // the issued note passes to that wallet, whole.
    let holder_wallet = Wallet::new(&mut OsRng);
    let holder_funds = Opened::new(5, 55);
    let holder_account = AccountOpening {
        handle: holder_wallet.address.spend.compress().to_bytes(),
        asset_id: registered.cash_asset_id,
        commitment: holder_funds.commitment(),
        issuance_nonce: id(0xe8),
    };
    let holder_account_receipt = open_account(net, &holder_account);
    let received = note_transfer::transfer(net, notes, 0, &holder_wallet);
    let issued_note = &notes.receivable_ring[0];
    let other_note = &notes.receivable_ring[1];
    assert_eq!(issued.issuance.receivable_reference, issued_note.note_id);
    assert_eq!(
        notes.receivable_note_fixtures.notes[1].opening.value, issued.face.value,
        "the scenario's other note must carry the same face value as the issued one"
    );

    // The creditor reports 60 of 100. After the due date it proves the
    // shortfall of 40, the stream defaults, and the default is attested.
    let report_receipt = servicing::post_receipt(
        net,
        &servicing::creditor_receipt(registered, streamed, reported, 0x5a, 0x5b),
    );
    servicing::wait_past_due(streamed);
    let paid = reported;
    let assessed = servicing::assess_shortfall(net, streamed, paid, 0x5c);
    let defaulted = servicing::default_stream(net, registered, streamed, &assessed.assessment);
    let attested = servicing::attest_default(
        net,
        registered,
        streamed,
        &assessed.assessment,
        &defaulted.stream,
        servicing::FIRST_ATTESTATION,
    );

    // The former holder claims the shortfall with the note the issuance
    // names, as it could have had it kept the note. The transfer consumed
    // that note's serial.
    let former = ClaimInputs {
        net,
        issuance: &issued.issuance,
        guarantee: &guaranteed.guarantee,
        coverage,
        default_attestation: &attested.default,
        assessment: &assessed.assessment,
        series: &facility.series.series,
        verifier: &cleared.verifier,
        frost_keys: &cleared.frost_keys,
        frost_public: &cleared.frost_public,
        holding: Holding::issued(notes, 0),
        service_terms: &streamed.service_terms,
        installment: Installment {
            due,
            paid,
            recovered: Opened::ZERO,
        },
        claim: Opened::new(40, 87),
        recipient_handle: accounts.creditor_account.handle,
        recovery_wallet: &funded.guarantor_recovery_wallet,
        recovery_slot: &funded.recovery_slot,
        seeds: FORMER_HOLDER_CLAIM,
    };
    let former_claim = claim::prepare(&former);
    let former_refused = require_refusal(
        peers,
        || former_claim.offer(net),
        SPENT_NOTE_REFUSAL,
        "the former holder's claim with the note it transferred",
    );

    // The new holder claims with its own note and says nothing of where the
    // note came from.
    let unlinked = ClaimInputs {
        holding: Holding {
            transferred: None,
            ..received.holding()
        },
        recipient_handle: holder_account.handle,
        seeds: UNLINKED_CLAIM,
        ..former
    };
    let unlinked_claim = claim::prepare(&unlinked);
    let unlinked_refused = require_refusal(
        peers,
        || unlinked_claim.offer(net),
        MISSING_TRANSFER_REFUSAL,
        "the new holder's claim without the record of its transfer",
    );

    // The holder of another note of the same asset and face value claims
    // with that note. It presents the new holder's transfer, and a proof,
    // valid for its own note, that the note carries the issued face value.
    let other = ClaimInputs {
        holding: Holding {
            transferred: Some(&received.handed_over),
            ..Holding::issued(notes, 1)
        },
        seeds: OTHER_NOTE_CLAIM,
        ..former
    };
    let other_claim = claim::prepare(&other);
    assert_eq!(other_claim.receivable_note_id, other_note.note_id);
    let other_refused = require_refusal(
        peers,
        || other_claim.offer(net),
        ANOTHER_HOLDERS_TRANSFER_REFUSAL,
        "the claim on another note under the new holder's transfer",
    );

    // The new holder claims with its note and the transfer, and with the
    // face proof of another claim of its own in place of this claim's. The
    // proof is bound to the claim it was made for.
    let own = ClaimInputs {
        holding: received.holding(),
        recipient_handle: holder_account.handle,
        seeds: PROOF_DONOR_CLAIM,
        ..former
    };
    let donor = claim::prepare(&own);
    let mut replayed_claim = claim::prepare(&ClaimInputs {
        seeds: REPLAYED_PROOF_CLAIM,
        ..own
    });
    assert_ne!(donor.claim.claim_id, replayed_claim.claim.claim_id);
    replayed_claim.settlement.successor_face = donor.settlement.successor_face.clone();
    let replayed_refused = require_refusal(
        peers,
        || replayed_claim.offer(net),
        FACE_PROOF_REFUSAL,
        "the new holder's claim with the face proof of another claim",
    );

    // The new holder claims with its note, the transfer, and the proof that
    // the note carries the issued face value. It draws 40 into its own
    // account; the guarantor gets 60 of its 100 back.
    let inputs = ClaimInputs {
        seeds: FIRST_CLAIM,
        ..own
    };
    let prepared = claim::prepare(&inputs);
    assert_eq!(prepared.receivable_note_id, received.note.note_id);
    let cash = ClaimCash {
        source_handle: accounts.source_handle,
        source: funded.source_after,
        recipient_handle: holder_account.handle,
        recipient: Balance {
            sequence: 0,
            funds: holder_funds,
        },
    };
    let settled = claim_settlement::settle(net, &guaranteed.guarantee, coverage, &prepared, &cash);
    let recovered = prepared.amount;
    let observed = claim_settlement::observe(&inputs, &prepared, &settled, recovered);

    // The scenario's own arithmetic: the draw is the whole shortfall. What
    // the chain holds is read below.
    let outstanding = due.minus(paid).minus(recovered);
    assert_eq!(
        outstanding.value, 0,
        "the scenario's claim must be the whole shortfall"
    );
    // Neither the transfer nor the draw touches the creditor's own account or
    // the collection account.
    let creditor_untouched = Balance {
        sequence: 0,
        funds: accounts.creditor_funds,
    };
    let collection_untouched = Balance {
        sequence: 0,
        funds: accounts.collection_funds,
    };
    let final_books = final_books::read(
        net,
        &Books {
            stream_id: streamed.stream_id,
            facility_id: facility.facility_id,
            last_draw: &settled.tx,
            balances: &[
                (
                    "fundingAccount",
                    accounts.source_handle,
                    settled.source_after,
                ),
                (
                    "holderAccount",
                    holder_account.handle,
                    settled.recipient_after,
                ),
                ("escrow", settled.escrow_handle, EMPTIED_ESCROW),
                (
                    "creditorAccount",
                    accounts.creditor_account.handle,
                    creditor_untouched,
                ),
                (
                    "collectionAccount",
                    accounts.collection_account.handle,
                    collection_untouched,
                ),
            ],
            paid,
            recovered,
            drawn: &[Drawn {
                guarantee_id: guaranteed.guarantee.guarantee_id,
                hold_id: facility.holds[0].hold_id,
                coverage,
                claim: &prepared,
            }],
        },
    );

    let mut accepted = onboarding_receipts(registered, notes, accounts, streamed);
    accepted.extend(
        [
            ("series", json!(facility.series_receipt)),
            ("creditFacility", json!(facility.grant_receipt)),
            ("creditHold", json!(facility.holds[0].receipt)),
            ("deccpSetup", json!(cleared.clearing_setup.receipts)),
            ("settlementVerifier", json!(cleared.verifier_receipt)),
            ("servicingTerms", json!(terms_receipt)),
            ("aethelGuarantee", json!(guaranteed.guarantee_receipt)),
            ("guaranteeFunding", json!(funded.funding_receipt)),
            ("receivableIssuance", json!(issued.issuance_receipt)),
            ("holderAccount", json!(holder_account_receipt)),
            ("noteTransfer", json!(received.receipt)),
            ("reported60", json!(report_receipt)),
            ("assessmentAt40", json!(assessed.receipt)),
            (
                "defaultStreamTransition",
                json!(defaulted.transition_receipt),
            ),
            ("attestationAt40", json!(attested.receipt)),
        ]
        .map(|(name, receipt)| (name.to_string(), receipt)),
    );
    let report = json!({
        "status":"passed",
        "scenario":"transferred-claim",
        "chainID":net.chain,
        "stateRootBefore":net.root["stateRoot"],
        "units":{
            "due":due.value,"reportedBeforeDue":reported.value,
            "coverage":coverage.value,"receivableFace":issued.face.value,
            "holderAccountBefore":holder_funds.value,"creditorAccountBefore":accounts.creditor_funds.value},
        "identifiers":{
            "streamID":hex::encode(streamed.stream_id),"seriesID":hex::encode(facility.series_id),
            "facilityID":hex::encode(facility.facility_id),
            "guaranteeID":hex::encode(guaranteed.guarantee.guarantee_id),
            "holdID":hex::encode(facility.holds[0].hold_id),
            "fundingAccountHandle":hex::encode(accounts.source_handle),
            "creditorAccountHandle":hex::encode(accounts.creditor_account.handle),
            "collectionAccountHandle":hex::encode(accounts.collection_account.handle),
            "holderAccountHandle":hex::encode(holder_account.handle),
            "escrowHandle":hex::encode(settled.escrow_handle),
            "issuedNoteID":hex::encode(issued_note.note_id),
            "transferredNoteID":hex::encode(received.note.note_id),
            "otherNoteID":hex::encode(other_note.note_id),
            "transferOperationID":hex::encode(received.order.operation_id),
            "transferStatement":hex::encode(received.order.statement().unwrap())},
        "accepted":accepted,
        "transfer":received.report,
        "refused":{
            "formerHolderWithIssuedNote":refused(&former_claim, former_refused),
            "holderWithoutTransferRecord":refused(&unlinked_claim, unlinked_refused),
            "otherNoteUnderHoldersTransfer":refused(&other_claim, other_refused),
            "holderWithFaceProofOfAnotherClaim":refused(&replayed_claim, replayed_refused)},
        "draw":draw_report(&prepared, &settled, &observed),
        "drawCarriesTransferRecord":prepared.settlement.successor_face.is_some(),
        "finalUnits":{
            "due":due.value,"paid":paid.value,"recovered":recovered.value,"outstanding":outstanding.value,
            "holderAccount":settled.recipient_after.funds.value,
            "fundingAccount":settled.source_after.funds.value,
            "escrow":EMPTIED_ESCROW.funds.value,
            "creditorAccount":creditor_untouched.funds.value,
            "collectionAccount":collection_untouched.funds.value,
            "recoveryWallet":observed.recovered_units,
            "retainedReceivable":observed.retained_units},
        "final":final_books,
        "note":"FROST shares, note openings, and provider signing material remain memory-only",
    });
    require_every_block_listed(&report, &settled.tx["height"]);
    fs::write(
        net.evidence_dir.join("l1-transferred-claim.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}
