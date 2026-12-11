//! A repayment that settles on the ledger between a claim's preparation and
//! its offer.
//!
//! One installment of 100 is due, and one receivable of 100 is issued against
//! it under a guarantee that covers 100. The creditor reports 60 received
//! before the due date. After the due date the shortfall of 40 is proven, the
//! stream defaults, and the creditor prepares a claim of 40. Before the claim
//! is offered, the borrower pays 10 into the installment's collection account
//! with an ordinary account settlement.
//!
//! A settlement changes the account, not the repayment book: the book counts
//! a payment once a movement naming the settled order has been recorded, and
//! until then the account is ahead of the book. The scenario requires every
//! validator to refuse, in that state, both the claim and a fresh proof of the
//! old shortfall; then to record the payment once and refuse to record it
//! again; then to go on refusing the claim of 40. The draw it requires the
//! chain to accept recovers the 30 the payment left.

use super::accounts::{open_account, Accounts};
use super::claim::{self, ClaimInputs, ClaimSeeds, Installment, FIRST_CLAIM};
use super::claim_settlement::{
    self, assert_peers, draw_report, ClaimCash, EMPTIED_ESCROW, STALE_SHORTFALL_REFUSAL,
};
use super::evidence::{onboarding_receipts, require_every_block_listed};
use super::facility;
use super::final_books::{self, Books, Drawn};
use super::funding;
use super::guarantee;
use super::issuance;
use super::ledger_payment::{credit_movement, settle_payment, Held};
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::servicing::{self, AttestationSeeds};
use super::{id, require_refusal, settled_root, Balance, Opened};
use defmi::facility::AccountOpening;
use serde_json::{json, Value};
use std::fs;

/// The ledger's answer while a collection account has moved and its repayment
/// book has not recorded the movement.
const UNRECORDED_MOVEMENT_REFUSAL: &str = "on-chain collection account has unreconciled movements";
/// The ledger's answer to a movement the book has nothing left to record for.
const RECORDED_MOVEMENT_REFUSAL: &str =
    "collection movement is not the next settled account change";

/// The claim prepared before the borrower's payment settles.
const EARLY_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xe0,
    operation: 0xe1,
    instruction: 0xe2,
};

/// The repayment book as every validator answers it in the state the accepted
/// transaction `after` left, required to hold the installment as given: how
/// far it has followed the collection account, what it counts as paid,
/// whether the account is ahead of it, and no assessment it still treats as
/// current. Returns the five answers.
fn require_book(
    net: &Network,
    streamed: &StreamRegistered,
    after: &Value,
    followed: Balance,
    paid: Opened,
    pending: bool,
    when: &str,
) -> Value {
    let root = settled_root(&net.peers, when);
    assert_eq!(
        root, after["afterRoot"],
        "the book must be read in the state the transaction left {when}"
    );
    let snapshots = (0..net.peers.len())
        .map(|peer| servicing::servicing_snapshot(net, peer, streamed.stream_id))
        .collect::<Vec<_>>();
    assert_peers(&format!("the repayment book {when}"), &snapshots, &root);
    let snapshot = &snapshots[0];
    let book = &snapshot["result"]["book"];
    let cursor = &book["cursors"][0];
    assert_eq!(
        cursor["sequence"], followed.sequence,
        "the book must have followed {} movements {when}: {snapshot}",
        followed.sequence
    );
    assert_eq!(
        cursor["balance"],
        serde_json::to_value(followed.funds.commitment()).unwrap(),
        "the book must hold the collection account at {} units {when}",
        followed.funds.value
    );
    assert_eq!(
        cursor["paid"],
        serde_json::to_value(paid.commitment()).unwrap(),
        "the book must count {} units paid {when}",
        paid.value
    );
    assert_eq!(
        book["movementsPending"],
        json!([pending]),
        "whether the account is ahead of the book {when}: {snapshot}"
    );
    assert!(
        book["currentAssessment"].is_null(),
        "the book must hold no current assessment {when}: {snapshot}"
    );
    json!(snapshots)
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
    let native_payment = Opened::new(10, 54);
    let coverage = Opened::new(100, 68);
    let collection_before = Held {
        handle: accounts.collection_account.handle,
        balance: Balance {
            sequence: 0,
            funds: accounts.collection_funds,
        },
    };

    // One guarantee covering the whole installment, funded from the
    // guarantor's account, and the receivable it backs.
    let facility = facility::open_facility(
        net,
        registered,
        streamed,
        &[(facility::FIRST_HOLD, coverage)],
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

    // The borrower's own cash account, from which it will pay on the ledger.
    let borrower_funds = Opened::new(25, 53);
    let borrower_opening = AccountOpening {
        handle: id(0xc0),
        asset_id: registered.cash_asset_id,
        commitment: borrower_funds.commitment(),
        issuance_nonce: id(0xc1),
    };
    let borrower_before = Held {
        handle: borrower_opening.handle,
        balance: Balance {
            sequence: 0,
            funds: borrower_funds,
        },
    };
    let borrower_account_receipt = open_account(net, &borrower_opening);

    // The creditor reports 60 of 100. After the due date it proves the
    // shortfall of 40, the stream defaults, and the default is attested.
    let report_receipt = servicing::post_receipt(
        net,
        &servicing::creditor_receipt(registered, streamed, reported, 0x5a, 0x5b),
    );
    servicing::wait_past_due(streamed);
    let mut paid = reported;
    let assessed_at_40 = servicing::assess_shortfall(net, streamed, paid, 0x5c);
    let defaulted =
        servicing::default_stream(net, registered, streamed, &assessed_at_40.assessment);
    let attested_at_40 = servicing::attest_default(
        net,
        registered,
        streamed,
        &assessed_at_40.assessment,
        &defaulted.stream,
        servicing::FIRST_ATTESTATION,
    );

    // The creditor prepares its claim: the whole shortfall of 40. Before the
    // claim is offered the borrower's payment of 10 settles. The account has
    // moved; the book still counts 60 and no longer holds the assessment as
    // current.
    let early_inputs = ClaimInputs {
        net,
        issuance: &issued.issuance,
        guarantee: &guaranteed.guarantee,
        coverage,
        default_attestation: &attested_at_40.default,
        assessment: &assessed_at_40.assessment,
        series: &facility.series.series,
        verifier: &cleared.verifier,
        frost_keys: &cleared.frost_keys,
        frost_public: &cleared.frost_public,
        receivable_notes: &notes.receivable_note_fixtures,
        receivable_note_index: 0,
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
        seeds: EARLY_CLAIM,
    };
    let early = claim::prepare(&early_inputs);
    let settlement = settle_payment(
        net,
        registered.cash_asset_id,
        borrower_before,
        collection_before,
        native_payment,
    );
    let book_after_settlement = require_book(
        net,
        streamed,
        &settlement.receipt,
        collection_before.balance,
        paid,
        true,
        "while the payment is unrecorded",
    );

    // With the payment unrecorded, the claim is refused, and so is a fresh
    // proof of the shortfall of 40: the creditor cannot assess its way past a
    // payment the ledger has settled.
    let unrecorded_claim_refused = require_refusal(
        peers,
        || early.offer(net),
        UNRECORDED_MOVEMENT_REFUSAL,
        "the claim offered while the payment is unrecorded",
    );
    let (reassessment_at_40, _) = servicing::shortfall_assessment(streamed, paid, 0xc9);
    let unrecorded_assessment_refused = require_refusal(
        peers,
        || servicing::offer_command(net, &reassessment_at_40),
        UNRECORDED_MOVEMENT_REFUSAL,
        "the shortfall proven again while the payment is unrecorded",
    );

    // The payment is recorded: the book has followed the account and counts
    // 70. Recording the same settlement again is refused.
    let movement_receipt = servicing::submit_command(
        net,
        &credit_movement(streamed, &settlement, native_payment, 0xc7),
    );
    paid = paid.plus(native_payment);
    let book_after_movement = require_book(
        net,
        streamed,
        &movement_receipt,
        settlement.payee.balance,
        paid,
        false,
        "once the payment is recorded",
    );
    let repeated = credit_movement(streamed, &settlement, native_payment, 0xc8);
    let repeated_movement_refused = require_refusal(
        peers,
        || servicing::offer_command(net, &repeated),
        RECORDED_MOVEMENT_REFUSAL,
        "the payment recorded a second time",
    );

    // The claim of 40 names a shortfall the book no longer holds.
    let stale_claim_refused = require_refusal(
        peers,
        || early.offer(net),
        STALE_SHORTFALL_REFUSAL,
        "the claim of 40 once the payment is recorded",
    );

    // The creditor proves the shortfall again, now 30, has the default
    // attested for it, and draws 30. The guarantor gets 70 of its 100 back.
    let assessed_at_30 = servicing::assess_shortfall(net, streamed, paid, 0xb2);
    let attested_at_30 = servicing::attest_default(
        net,
        registered,
        streamed,
        &assessed_at_30.assessment,
        &defaulted.stream,
        AttestationSeeds {
            operation: 0xb3,
            attestation: 0xb4,
        },
    );
    let inputs = ClaimInputs {
        default_attestation: &attested_at_30.default,
        assessment: &assessed_at_30.assessment,
        installment: Installment {
            due,
            paid,
            recovered: Opened::ZERO,
        },
        claim: Opened::new(30, 86),
        seeds: FIRST_CLAIM,
        ..early_inputs
    };
    let prepared = claim::prepare(&inputs);
    let cash = ClaimCash {
        source_handle: accounts.source_handle,
        source: funded.source_after,
        recipient_handle: accounts.creditor_account.handle,
        recipient: Balance {
            sequence: 0,
            funds: accounts.creditor_funds,
        },
    };
    let settled = claim_settlement::settle(net, &guaranteed.guarantee, coverage, &prepared, &cash);
    let recovered = prepared.amount;
    let observed = claim_settlement::observe(&inputs, &prepared, &settled, recovered);

    // The scenario's own arithmetic: the draw is the shortfall the payment
    // left. What the chain holds is read below.
    let outstanding = due.minus(paid).minus(recovered);
    assert_eq!(
        outstanding.value, 0,
        "the scenario's claim must be the shortfall the payment left"
    );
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
                    "creditorAccount",
                    accounts.creditor_account.handle,
                    settled.recipient_after,
                ),
                ("escrow", settled.escrow_handle, EMPTIED_ESCROW),
                (
                    "collectionAccount",
                    settlement.payee.handle,
                    settlement.payee.balance,
                ),
                (
                    "borrowerAccount",
                    settlement.payer.handle,
                    settlement.payer.balance,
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
    // The draw paid the creditor's cash account, so the book still follows
    // the collection account exactly as far as the payment took it.
    let final_book = &final_books["servicing"][0]["result"]["book"];
    assert_eq!(
        final_book["cursors"][0]["sequence"],
        settlement.payee.balance.sequence
    );
    assert_eq!(final_book["movementsPending"], json!([false]));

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
            ("borrowerAccount", json!(borrower_account_receipt)),
            ("reported60", json!(report_receipt)),
            ("assessmentAt40", json!(assessed_at_40.receipt)),
            (
                "defaultStreamTransition",
                json!(defaulted.transition_receipt),
            ),
            ("attestationAt40", json!(attested_at_40.receipt)),
            ("nativePayment10", json!(settlement.receipt)),
            ("movement10", json!(movement_receipt)),
            ("assessmentAt30", json!(assessed_at_30.receipt)),
            ("attestationAt30", json!(attested_at_30.receipt)),
        ]
        .map(|(name, receipt)| (name.to_string(), receipt)),
    );
    let report = json!({
        "status":"passed",
        "scenario":"native-payment",
        "chainID":net.chain,
        "stateRootBefore":net.root["stateRoot"],
        "units":{
            "due":due.value,"reportedBeforeDue":reported.value,"paidOnLedgerAfterDefault":native_payment.value,
            "coverage":coverage.value,"receivableFace":issued.face.value,
            "borrowerAccountBefore":borrower_before.balance.funds.value},
        "identifiers":{
            "streamID":hex::encode(streamed.stream_id),"seriesID":hex::encode(facility.series_id),
            "facilityID":hex::encode(facility.facility_id),
            "guaranteeID":hex::encode(guaranteed.guarantee.guarantee_id),
            "holdID":hex::encode(facility.holds[0].hold_id),
            "fundingAccountHandle":hex::encode(accounts.source_handle),
            "creditorAccountHandle":hex::encode(accounts.creditor_account.handle),
            "collectionAccountHandle":hex::encode(settlement.payee.handle),
            "borrowerAccountHandle":hex::encode(settlement.payer.handle),
            "escrowHandle":hex::encode(settled.escrow_handle),
            "receivableNoteID":hex::encode(prepared.receivable_note_id),
            "settlementOperationID":hex::encode(settlement.order.operation_id),
            "settlementStatement":hex::encode(settlement.order.statement().unwrap())},
        "accepted":accepted,
        "nativePayment":{
            "tx":settlement.receipt,"accountsAfter":settlement.accounts,
            "servicingWhileUnrecorded":book_after_settlement,
            "servicingOnceRecorded":book_after_movement},
        "refused":{
            "claimWhileUnrecorded":{"units":early.amount.value,"claimID":hex::encode(early.claim.claim_id),
                "refusal":unrecorded_claim_refused},
            "assessmentWhileUnrecorded":{"shortfallUnits":due.minus(reported).value,
                "refusal":unrecorded_assessment_refused},
            "movementRecordedTwice":{"units":native_payment.value,"refusal":repeated_movement_refused},
            "claimOnceRecorded":{"units":early.amount.value,"claimID":hex::encode(early.claim.claim_id),
                "refusal":stale_claim_refused}},
        "draw":draw_report(&prepared, &settled, &observed),
        "finalUnits":{
            "due":due.value,"paid":paid.value,"recovered":recovered.value,"outstanding":outstanding.value,
            "creditorAccount":settled.recipient_after.funds.value,
            "fundingAccount":settled.source_after.funds.value,
            "escrow":EMPTIED_ESCROW.funds.value,
            "collectionAccount":settlement.payee.balance.funds.value,
            "borrowerAccount":settlement.payer.balance.funds.value,
            "recoveryWallet":observed.recovered_units,
            "retainedReceivable":observed.retained_units},
        "final":final_books,
        "note":"FROST shares, note openings, and provider signing material remain memory-only",
    });
    require_every_block_listed(&report, &settled.tx["height"]);
    fs::write(
        net.evidence_dir.join("l1-native-payment.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}
