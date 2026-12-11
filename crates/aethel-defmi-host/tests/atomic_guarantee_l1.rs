//! Live five-validator acceptance driver for Aethel guarantee draws.
//!
//! These tests only submit normal RPC transactions to the isolated network in
//! `RUN_DIR`; they never write chain state directly. Signing material stays in
//! process and is not included in the evidence reports.
//!
//! Each test is one scenario and needs a fresh chain of its own, running this
//! host as its VM on five validators. `RUN_DIR/clients.json` names the chain:
//! `{"id": <chain id>, "urls": [<the five node URLs>]}`. A scenario claims its
//! `RUN_DIR` when it connects, so run one test by name per chain:
//!
//! ```text
//! RUN_DIR=... EVIDENCE_DIR=... cargo test --release --locked \
//!     -p aethel-defmi-host --test atomic_guarantee_l1 -- --ignored --nocapture \
//!     --exact guarantee_draw_and_servicing_settle_atomically_over_live_consensus
//! ```
//!
//! `guarantee_draw_and_servicing_settle_atomically_over_live_consensus` is one
//! guarantee and one draw. `EVIDENCE_DIR` receives `l1-draw.json` (the draw,
//! its resend, the refused second draw, accounts and notes as every validator
//! answers them) and `l1-setup.json` (the receipts that led up to it).
//!
//! `two_guarantees_recover_only_what_a_late_payment_left` is two guarantees on
//! one stream and a payment that arrives after the default. `EVIDENCE_DIR`
//! receives `l1-split-recovery.json`: every receipt, the two refused claims
//! with the three refusals they met, both draws, and the final state as each
//! validator answers it.
//!
//! `a_native_repayment_is_counted_before_the_guarantee_pays` is one guarantee
//! and a repayment the borrower settles on the ledger, into the installment's
//! collection account, after the claim has been prepared. `EVIDENCE_DIR`
//! receives `l1-native-payment.json`: every receipt, the two refusals met
//! while the payment was unrecorded, the refused second recording, the
//! refused claim once it was recorded, the draw, and the final state as each
//! validator answers it.
//!
//! `a_transferred_receivable_draws_the_guarantee_for_its_new_holder` is one
//! guarantee and a receivable whose note passes to another holder, by an
//! ordinary note settlement, before the default. `EVIDENCE_DIR` receives
//! `l1-transferred-claim.json`: every receipt, the transfer as every
//! validator answers it and as the new holder's wallet reads it, the four
//! refused claims (the former holder's, the new holder's without the record
//! of its transfer, another note's under that record, and the new holder's
//! with a face proof made for another claim), the new holder's draw, and the
//! final state as each validator answers it.
//!
//! Give the network a host built by `cargo build --release -p
//! aethel-defmi-host --bin aethel-defmi-host` and copied out of `target`
//! before any test runs: `cargo test` puts its own build of the host at the
//! same path, compiled with this test target's dev-dependency features.
//!
//! A validator refuses a transaction only in a proposer slot of its own, so a
//! scenario waits for the slowest of the five each time it offers one that
//! must be refused. That wait is usually under a minute and has no fixed
//! bound; every refusal in the reports carries the time each validator took.
//!
//! Each phase below is one module: it submits its transactions in order and
//! returns what later phases use.

#[path = "atomic_guarantee_l1/accounts.rs"]
mod accounts;
#[path = "atomic_guarantee_l1/chain.rs"]
mod chain;
#[path = "atomic_guarantee_l1/claim.rs"]
mod claim;
#[path = "atomic_guarantee_l1/claim_settlement.rs"]
mod claim_settlement;
#[path = "atomic_guarantee_l1/clearing.rs"]
mod clearing;
#[path = "atomic_guarantee_l1/draw.rs"]
mod draw;
#[path = "atomic_guarantee_l1/evidence.rs"]
mod evidence;
#[path = "atomic_guarantee_l1/facility.rs"]
mod facility;
#[path = "atomic_guarantee_l1/final_books.rs"]
mod final_books;
#[path = "atomic_guarantee_l1/funding.rs"]
mod funding;
#[path = "atomic_guarantee_l1/guarantee.rs"]
mod guarantee;
#[path = "atomic_guarantee_l1/issuance.rs"]
mod issuance;
#[path = "atomic_guarantee_l1/ledger_payment.rs"]
mod ledger_payment;
#[path = "atomic_guarantee_l1/native_notes.rs"]
mod native_notes;
#[path = "atomic_guarantee_l1/native_payment.rs"]
mod native_payment;
#[path = "atomic_guarantee_l1/network.rs"]
mod network;
#[path = "atomic_guarantee_l1/note_issuance.rs"]
mod note_issuance;
#[path = "atomic_guarantee_l1/note_transfer.rs"]
mod note_transfer;
#[path = "atomic_guarantee_l1/provider.rs"]
mod provider;
#[path = "atomic_guarantee_l1/registry.rs"]
mod registry;
#[path = "atomic_guarantee_l1/servicing.rs"]
mod servicing;
#[path = "atomic_guarantee_l1/split_recovery.rs"]
mod split_recovery;
#[path = "support/mod.rs"]
mod support;
#[path = "atomic_guarantee_l1/transferred_claim.rs"]
mod transferred_claim;

use chain::{
    approval_json, evidence_dir, frost_key_packages, frost_sign, id, issue, now, purpose_key,
    require_refusal, rpc, run_dir, settled_root, state_root, submit, threshold_range,
    verifier_wire, wait_accepted, wire, Balance, Opened,
};

#[test]
#[ignore = "requires the dedicated five-validator network and the parent API build"]
fn guarantee_draw_and_servicing_settle_atomically_over_live_consensus() {
    let net = network::connect("guarantee-draw");
    let registered = registry::register(&net);
    let notes = note_issuance::issue_notes(&net, &registered, [100, 100, 100, 100]);
    let accounts = accounts::open_accounts(&net, &registered);
    let streamed = provider::register_stream(&net, &registered, &accounts);
    let facility = facility::open_facility(
        &net,
        &registered,
        &streamed,
        &[(facility::FIRST_HOLD, Opened::new(100, 68))],
    );
    let cleared = guarantee::clear_facility(&net, &registered, &notes, &streamed, &facility);
    let guaranteed = guarantee::record_guarantee(
        &net,
        &registered,
        &streamed,
        &facility,
        &facility.holds[0],
        guarantee::FIRST_GUARANTEE,
    );
    let funded = funding::fund_guarantee(
        &net,
        &registered,
        &accounts,
        &streamed,
        &guaranteed,
        Balance {
            sequence: 0,
            funds: accounts.source_funds,
        },
        0x7f,
    );
    let issued = issuance::issue_receivable(
        &net,
        &notes,
        &accounts,
        &streamed,
        &facility,
        &cleared,
        &guaranteed,
        0,
        Opened::ZERO,
        issuance::FIRST_ISSUANCE,
    );
    let serviced = servicing::service_to_default(&net, &registered, &streamed, &cleared);
    evidence::draw_and_report(
        &net,
        &registered,
        &notes,
        &accounts,
        &streamed,
        &facility,
        &cleared,
        &guaranteed,
        &funded,
        &issued,
        &serviced,
    );
}

#[test]
#[ignore = "requires the dedicated five-validator network and the parent API build"]
fn two_guarantees_recover_only_what_a_late_payment_left() {
    let net = network::connect("split-recovery");
    let registered = registry::register(&net);
    let notes = note_issuance::issue_notes(&net, &registered, [50, 50, 100, 100]);
    let accounts = accounts::open_accounts(&net, &registered);
    let streamed = provider::register_stream(&net, &registered, &accounts);
    split_recovery::run(&net, &registered, &notes, &accounts, &streamed);
}

#[test]
#[ignore = "requires the dedicated five-validator network and the parent API build"]
fn a_native_repayment_is_counted_before_the_guarantee_pays() {
    let net = network::connect("native-payment");
    let registered = registry::register(&net);
    let notes = note_issuance::issue_notes(&net, &registered, [100, 100, 100, 100]);
    let accounts = accounts::open_accounts(&net, &registered);
    let streamed = provider::register_stream(&net, &registered, &accounts);
    native_payment::run(&net, &registered, &notes, &accounts, &streamed);
}

#[test]
#[ignore = "requires the dedicated five-validator network and the parent API build"]
fn a_transferred_receivable_draws_the_guarantee_for_its_new_holder() {
    let net = network::connect("transferred-claim");
    let registered = registry::register(&net);
    let notes = note_issuance::issue_notes(&net, &registered, [100, 100, 100, 100]);
    let accounts = accounts::open_accounts(&net, &registered);
    let streamed = provider::register_stream(&net, &registered, &accounts);
    transferred_claim::run(&net, &registered, &notes, &accounts, &streamed);
}
