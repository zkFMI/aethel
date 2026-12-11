//! Live five-validator acceptance driver for an Aethel guarantee draw.
//!
//! This test only submits normal RPC transactions to the isolated network in
//! `RUN_DIR`; it never writes chain state directly. Signing material stays in
//! process and is not included in the evidence report.
//!
//! It needs a fresh chain running this host as its VM on five validators.
//! `RUN_DIR/clients.json` names it: `{"id": <chain id>, "urls": [<the five
//! node URLs>]}`. `EVIDENCE_DIR` receives `l1-draw.json` (the draw, its
//! resend, the refused second draw, accounts and notes as every validator
//! answers them) and `l1-setup.json` (the receipts that led up to it).
//!
//! ```text
//! RUN_DIR=... EVIDENCE_DIR=... cargo test --release --locked \
//!     -p aethel-defmi-host --test atomic_guarantee_l1 -- --ignored --nocapture
//! ```
//!
//! Each phase below is one module: it submits its transactions in order and
//! returns what later phases use.

#[path = "atomic_guarantee_l1/accounts.rs"]
mod accounts;
#[path = "atomic_guarantee_l1/chain.rs"]
mod chain;
#[path = "atomic_guarantee_l1/clearing.rs"]
mod clearing;
#[path = "atomic_guarantee_l1/draw.rs"]
mod draw;
#[path = "atomic_guarantee_l1/evidence.rs"]
mod evidence;
#[path = "atomic_guarantee_l1/facility.rs"]
mod facility;
#[path = "atomic_guarantee_l1/funding.rs"]
mod funding;
#[path = "atomic_guarantee_l1/guarantee.rs"]
mod guarantee;
#[path = "atomic_guarantee_l1/issuance.rs"]
mod issuance;
#[path = "atomic_guarantee_l1/native_notes.rs"]
mod native_notes;
#[path = "atomic_guarantee_l1/network.rs"]
mod network;
#[path = "atomic_guarantee_l1/note_issuance.rs"]
mod note_issuance;
#[path = "atomic_guarantee_l1/provider.rs"]
mod provider;
#[path = "atomic_guarantee_l1/registry.rs"]
mod registry;
#[path = "atomic_guarantee_l1/servicing.rs"]
mod servicing;
#[path = "support/mod.rs"]
mod support;

use chain::{
    approval_json, evidence_dir, frost_key_packages, frost_sign, id, issue, now, purpose_key, rpc,
    run_dir, submit, threshold_range, verifier_wire, wait_accepted, wait_refused, wire,
};

#[test]
#[ignore = "requires the dedicated five-validator network and the parent API build"]
fn guarantee_draw_and_servicing_settle_atomically_over_live_consensus() {
    let net = network::connect();
    let registered = registry::register(&net);
    let notes = note_issuance::issue_notes(&net, &registered);
    let accounts = accounts::open_accounts(&net, &registered);
    let streamed = provider::register_stream(&net, &registered, &accounts);
    let facility = facility::open_facility(&net, &registered, &accounts, &streamed);
    let guaranteed = guarantee::guarantee(&net, &registered, &notes, &streamed, &facility);
    let funded = funding::fund_guarantee(
        &net,
        &registered,
        &accounts,
        &streamed,
        &facility,
        &guaranteed,
    );
    let issued =
        issuance::issue_receivable(&net, &notes, &accounts, &streamed, &facility, &guaranteed);
    let serviced = servicing::service_to_default(&net, &registered, &streamed, &guaranteed);
    evidence::draw_and_report(
        &net,
        &registered,
        &notes,
        &accounts,
        &streamed,
        &facility,
        &guaranteed,
        &funded,
        &issued,
        &serviced,
    );
}
