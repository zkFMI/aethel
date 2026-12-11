//! Two guarantees on one stream, and a payment that arrives after default.
//!
//! One installment of 100 is due. Two receivables of 50 are issued against
//! it, each bound to a guarantee of its own: 25 of coverage on the first, 35
//! on the second, each with its own hold, escrow and recovery key. The
//! borrower pays 60 before the due date and 10 more after the default has
//! been attested.
//!
//! A claim is the lesser of its guarantee's coverage and the shortfall left,
//! and it is proven against one assessment of the installment. So a claim
//! computed before the late payment, or before the other guarantee paid, is a
//! claim on a state the chain no longer holds. The scenario offers both and
//! requires every validator to refuse them; the two draws it requires the
//! chain to accept recover exactly the 30 the late payment left.

use super::accounts::Accounts;
use super::claim::{self, ClaimInputs, ClaimSeeds, Installment, PreparedClaim, FIRST_CLAIM};
use super::claim_settlement::{self, ClaimCash, Observed, Settled, STALE_SHORTFALL_REFUSAL};
use super::evidence::{onboarding_receipts, require_every_block_listed};
use super::facility::{self, Facility, HoldSeeds};
use super::final_books::{self, Books, Drawn};
use super::funding::{self, Funded};
use super::guarantee::{self, Cleared, GuaranteeSeeds, Guaranteed};
use super::issuance::{self, IssuanceSeeds, Issued};
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::servicing::{self, Assessed, AttestationSeeds, Attested};
use super::{require_refusal, Balance, Opened};
use serde_json::{json, Value};
use std::fs;

/// The ledger's answer to a claim whose default attestation names an
/// assessment the creditor has since replaced.
const OUTDATED_DEFAULT_REFUSAL: &str =
    "default attestation does not name the current on-chain shortfall";

/// One receivable with the guarantee that backs it.
struct Backed {
    guaranteed: Guaranteed,
    funded: Funded,
    issued: Issued,
    note_index: usize,
}

struct BackingSeeds {
    hold: HoldSeeds,
    guarantee: GuaranteeSeeds,
    funding: u8,
    issuance: IssuanceSeeds,
}
const BACKING: [BackingSeeds; 2] = [
    BackingSeeds {
        hold: facility::FIRST_HOLD,
        guarantee: guarantee::FIRST_GUARANTEE,
        funding: 0x7f,
        issuance: issuance::FIRST_ISSUANCE,
    },
    BackingSeeds {
        hold: facility::SECOND_HOLD,
        guarantee: guarantee::SECOND_GUARANTEE,
        funding: 0xaa,
        issuance: issuance::SECOND_ISSUANCE,
    },
];
/// The claim on the second guarantee computed before the late payment.
const EARLY_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xd4,
    operation: 0xd5,
    instruction: 0xd6,
};
/// The claim on the second guarantee computed before the first one paid.
const DOUBLE_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xd7,
    operation: 0xd8,
    instruction: 0xd9,
};
const SECOND_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xda,
    operation: 0xdb,
    instruction: 0xdc,
};

/// What every claim of the scenario shares.
struct Parties<'a> {
    net: &'a Network,
    notes: &'a IssuedNotes,
    streamed: &'a StreamRegistered,
    facility: &'a Facility,
    cleared: &'a Cleared,
    creditor_handle: [u8; 32],
}

impl<'a> Parties<'a> {
    /// A claim of `amount` on `backed`'s guarantee, against the default
    /// `attested` for the shortfall `assessed`, with the installment as the
    /// creditor's books hold it at that moment.
    fn claim(
        &self,
        backed: &'a Backed,
        attested: &'a Attested,
        assessed: &'a Assessed,
        installment: Installment,
        amount: Opened,
        seeds: ClaimSeeds,
    ) -> ClaimInputs<'a> {
        ClaimInputs {
            net: self.net,
            issuance: &backed.issued.issuance,
            guarantee: &backed.guaranteed.guarantee,
            coverage: backed.guaranteed.coverage,
            default_attestation: &attested.default,
            assessment: &assessed.assessment,
            series: &self.facility.series.series,
            verifier: &self.cleared.verifier,
            frost_keys: &self.cleared.frost_keys,
            frost_public: &self.cleared.frost_public,
            receivable_notes: &self.notes.receivable_note_fixtures,
            receivable_note_index: backed.note_index,
            service_terms: &self.streamed.service_terms,
            installment,
            claim: amount,
            recipient_handle: self.creditor_handle,
            recovery_wallet: &backed.funded.guarantor_recovery_wallet,
            recovery_slot: &backed.funded.recovery_slot,
            seeds,
        }
    }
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
    let paid_before_due = streamed.first_receipt;
    let late_payment = Opened::new(10, 52);
    let coverage = [Opened::new(25, 68), Opened::new(35, 69)];

    // One facility with a hold per guarantee, then each guarantee in turn:
    // record it against the stream as it stands, fund its escrow from the
    // guarantor's one funding account, and issue the receivable it backs.
    let facility = facility::open_facility(
        net,
        registered,
        streamed,
        &[
            (BACKING[0].hold, coverage[0]),
            (BACKING[1].hold, coverage[1]),
        ],
    );
    let cleared = guarantee::clear_facility(net, registered, notes, streamed, &facility);
    let terms_receipt = servicing::register_terms(net, streamed, &cleared);
    let mut source = Balance {
        sequence: 0,
        funds: accounts.source_funds,
    };
    let mut pledged = Opened::ZERO;
    let mut backed = Vec::with_capacity(BACKING.len());
    for (note_index, seeds) in BACKING.iter().enumerate() {
        let guaranteed = guarantee::record_guarantee(
            net,
            registered,
            streamed,
            &facility,
            &facility.holds[note_index],
            seeds.guarantee,
        );
        let funded = funding::fund_guarantee(
            net,
            registered,
            accounts,
            streamed,
            &guaranteed,
            source,
            seeds.funding,
        );
        let issued = issuance::issue_receivable(
            net,
            notes,
            accounts,
            streamed,
            &facility,
            &cleared,
            &guaranteed,
            note_index,
            pledged,
            seeds.issuance,
        );
        source = funded.source_after;
        pledged = issued.pledged;
        backed.push(Backed {
            guaranteed,
            funded,
            issued,
            note_index,
        });
    }
    assert_eq!(
        due.minus(pledged).value,
        0,
        "the two receivables must pledge the whole amount due"
    );
    let parties = Parties {
        net,
        notes,
        streamed,
        facility: &facility,
        cleared: &cleared,
        creditor_handle: accounts.creditor_account.handle,
    };

    // The borrower pays 60 of 100. After the due date the creditor proves the
    // shortfall of 40, the stream defaults, and the default is attested.
    let payment_receipt = servicing::post_receipt(
        net,
        &servicing::creditor_receipt(registered, streamed, paid_before_due, 0x5a, 0x5b),
    );
    servicing::wait_past_due(streamed);
    let mut paid = paid_before_due;
    let mut recovered = Opened::ZERO;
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

    // The creditor computes its claim on the second guarantee: the lesser of
    // 35 of coverage and the shortfall of 40. Before it is offered, the
    // borrower pays 10 more, and the shortfall is 30. Every validator must
    // refuse the claim of 35.
    let early = claim::prepare(&parties.claim(
        &backed[1],
        &attested_at_40,
        &assessed_at_40,
        Installment {
            due,
            paid,
            recovered,
        },
        Opened::new(35, 87),
        EARLY_CLAIM,
    ));
    let late_payment_receipt = servicing::post_receipt(
        net,
        &servicing::creditor_receipt(registered, streamed, late_payment, 0xb0, 0xb1),
    );
    paid = paid.plus(late_payment);
    let after_late_payment = servicing::servicing_snapshot(net, 0, streamed.stream_id);
    assert!(
        after_late_payment["result"]["book"]["currentAssessment"].is_null(),
        "a payment must leave the stream without a current assessment: {after_late_payment}"
    );
    let early_refused = require_refusal(
        peers,
        || early.offer(net),
        STALE_SHORTFALL_REFUSAL,
        "the claim computed before the late payment",
    );

    // The creditor proves the shortfall again, now 30, and has the default
    // attested for it. Two claims are computed against it at the same moment:
    // 25 on the first guarantee (all its coverage) and 30 on the second (the
    // whole shortfall). Each is right on its own; together they would recover
    // 55 for a shortfall of 30.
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
    let installment_at_30 = Installment {
        due,
        paid,
        recovered,
    };
    let first_inputs = parties.claim(
        &backed[0],
        &attested_at_30,
        &assessed_at_30,
        installment_at_30,
        Opened::new(25, 86),
        FIRST_CLAIM,
    );
    let first = claim::prepare(&first_inputs);
    let double = claim::prepare(&parties.claim(
        &backed[1],
        &attested_at_30,
        &assessed_at_30,
        installment_at_30,
        Opened::new(30, 88),
        DOUBLE_CLAIM,
    ));
    let first_cash = ClaimCash {
        source_handle: accounts.source_handle,
        source,
        recipient_handle: accounts.creditor_account.handle,
        recipient: Balance {
            sequence: 0,
            funds: accounts.creditor_funds,
        },
    };
    let first_settled = claim_settlement::settle(
        net,
        &backed[0].guaranteed.guarantee,
        coverage[0],
        &first,
        &first_cash,
    );
    recovered = recovered.plus(first.amount);
    let first_observed =
        claim_settlement::observe(&first_inputs, &first, &first_settled, recovered);

    // The first draw recovered 25, so 5 is left. The claim of 30 is refused,
    // and it stays refused once the creditor has assessed the shortfall again
    // and had the default attested anew: its attestation is no longer the
    // current one.
    let double_refused = require_refusal(
        peers,
        || double.offer(net),
        STALE_SHORTFALL_REFUSAL,
        "the claim computed before the first guarantee paid",
    );
    let assessed_after_draw = servicing::assess_shortfall(net, streamed, paid, 0xb5);
    let attested_after_draw = servicing::attest_default(
        net,
        registered,
        streamed,
        &assessed_after_draw.assessment,
        &defaulted.stream,
        AttestationSeeds {
            operation: 0xb6,
            attestation: 0xb7,
        },
    );
    let outdated_refused = require_refusal(
        peers,
        || double.offer(net),
        OUTDATED_DEFAULT_REFUSAL,
        "the same claim after the shortfall was assessed again",
    );

    // The second guarantee pays the 5 that is left and gets 30 of its 35 back.
    let second_inputs = parties.claim(
        &backed[1],
        &attested_after_draw,
        &assessed_after_draw,
        Installment {
            due,
            paid,
            recovered,
        },
        Opened::new(5, 89),
        SECOND_CLAIM,
    );
    let second = claim::prepare(&second_inputs);
    let second_cash = ClaimCash {
        source: first_settled.source_after,
        recipient: first_settled.recipient_after,
        ..first_cash
    };
    let second_settled = claim_settlement::settle(
        net,
        &backed[1].guaranteed.guarantee,
        coverage[1],
        &second,
        &second_cash,
    );
    recovered = recovered.plus(second.amount);
    let second_observed =
        claim_settlement::observe(&second_inputs, &second, &second_settled, recovered);

    // The scenario's own arithmetic: its two claims are the shortfall the
    // late payment left. What the chain holds is read below.
    let outstanding = due.minus(paid).minus(recovered);
    assert_eq!(
        outstanding.value, 0,
        "the scenario's claims must add up to the shortfall the late payment left"
    );
    let final_books = final_books::read(
        net,
        &Books {
            stream_id: streamed.stream_id,
            facility_id: facility.facility_id,
            last_draw: &second_settled.tx,
            balances: &[
                (
                    "fundingAccount",
                    accounts.source_handle,
                    second_settled.source_after,
                ),
                (
                    "creditorAccount",
                    accounts.creditor_account.handle,
                    second_settled.recipient_after,
                ),
                ("firstEscrow", first_settled.escrow_handle, EMPTIED_ESCROW),
                ("secondEscrow", second_settled.escrow_handle, EMPTIED_ESCROW),
            ],
            paid,
            recovered,
            drawn: &[
                Drawn {
                    guarantee_id: backed[0].guaranteed.guarantee.guarantee_id,
                    hold_id: facility.holds[0].hold_id,
                    coverage: coverage[0],
                    claim: &first,
                },
                Drawn {
                    guarantee_id: backed[1].guaranteed.guarantee.guarantee_id,
                    hold_id: facility.holds[1].hold_id,
                    coverage: coverage[1],
                    claim: &second,
                },
            ],
        },
    );

    let each =
        |receipt: fn(&Backed) -> &Value| json!(backed.iter().map(receipt).collect::<Vec<_>>());
    let mut accepted = onboarding_receipts(registered, notes, accounts, streamed);
    accepted.extend(
        [
            ("series", json!(facility.series_receipt)),
            ("creditFacility", json!(facility.grant_receipt)),
            (
                "creditHolds",
                json!(facility
                    .holds
                    .iter()
                    .map(|hold| &hold.receipt)
                    .collect::<Vec<_>>()),
            ),
            ("deccpSetup", json!(cleared.clearing_setup.receipts)),
            ("settlementVerifier", json!(cleared.verifier_receipt)),
            ("servicingTerms", json!(terms_receipt)),
            (
                "aethelGuarantees",
                each(|backed| &backed.guaranteed.guarantee_receipt),
            ),
            (
                "guaranteeFundings",
                each(|backed| &backed.funded.funding_receipt),
            ),
            (
                "receivableIssuances",
                each(|backed| &backed.issued.issuance_receipt),
            ),
            ("payment60", json!(payment_receipt)),
            ("assessmentAt40", json!(assessed_at_40.receipt)),
            (
                "defaultStreamTransition",
                json!(defaulted.transition_receipt),
            ),
            ("attestationAt40", json!(attested_at_40.receipt)),
            ("latePayment10", json!(late_payment_receipt)),
            ("assessmentAt30", json!(assessed_at_30.receipt)),
            ("attestationAt30", json!(attested_at_30.receipt)),
            (
                "assessmentAfterFirstDraw",
                json!(assessed_after_draw.receipt),
            ),
            (
                "attestationAfterFirstDraw",
                json!(attested_after_draw.receipt),
            ),
        ]
        .map(|(name, receipt)| (name.to_string(), receipt)),
    );
    let report = json!({
        "status":"passed",
        "scenario":"split-recovery",
        "chainID":net.chain,
        "stateRootBefore":net.root["stateRoot"],
        "units":{
            "due":due.value,"paidBeforeDue":paid_before_due.value,"paidAfterDefault":late_payment.value,
            "coverage":coverage.iter().map(|coverage| coverage.value).collect::<Vec<_>>(),
            "receivableFace":backed.iter().map(|backed| backed.issued.face.value).collect::<Vec<_>>()},
        "identifiers":{
            "streamID":hex::encode(streamed.stream_id),"seriesID":hex::encode(facility.series_id),
            "facilityID":hex::encode(facility.facility_id),
            "guaranteeIDs":backed.iter().map(|backed| hex::encode(backed.guaranteed.guarantee.guarantee_id)).collect::<Vec<_>>(),
            "holdIDs":facility.holds.iter().map(|hold| hex::encode(hold.hold_id)).collect::<Vec<_>>(),
            "fundingAccountHandle":hex::encode(accounts.source_handle),
            "creditorAccountHandle":hex::encode(accounts.creditor_account.handle),
            "escrowHandles":[hex::encode(first_settled.escrow_handle),hex::encode(second_settled.escrow_handle)],
            "receivableNoteIDs":[hex::encode(first.receivable_note_id),hex::encode(second.receivable_note_id)]},
        "accepted":accepted,
        "servicingAfterLatePayment":after_late_payment,
        "refusedClaims":{
            "computedBeforeLatePayment":refused_report(&early, &backed, &[&early_refused]),
            "computedBeforeFirstDraw":refused_report(&double, &backed, &[&double_refused, &outdated_refused])},
        "draws":{
            "first":draw_report(&first, &first_settled, &first_observed),
            "second":draw_report(&second, &second_settled, &second_observed)},
        "finalUnits":{
            "due":due.value,"paid":paid.value,"recovered":recovered.value,"outstanding":outstanding.value,
            "creditorAccount":second_settled.recipient_after.funds.value,
            "fundingAccount":second_settled.source_after.funds.value,
            "escrows":[EMPTIED_ESCROW.funds.value,EMPTIED_ESCROW.funds.value],
            "recoveryWallets":[first_observed.recovered_units,second_observed.recovered_units],
            "retainedReceivables":[first_observed.retained_units,second_observed.retained_units]},
        "final":final_books,
        "note":"FROST shares, note openings, and provider signing material remain memory-only",
    });
    require_every_block_listed(&report, &second_settled.tx["height"]);
    fs::write(
        net.evidence_dir.join("l1-split-recovery.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
}

/// An escrow once its guarantee has been drawn: moved once, holding nothing.
const EMPTIED_ESCROW: Balance = Balance {
    sequence: 1,
    funds: Opened::ZERO,
};

fn draw_report(prepared: &PreparedClaim, settled: &Settled, observed: &Observed) -> Value {
    json!({
        "units":prepared.amount.value,
        "claimID":hex::encode(prepared.claim.claim_id),
        "claimCommitment":hex::encode(prepared.claim.claim_amount_commitment),
        "settlementDigest":hex::encode(prepared.draw_digest),
        "tx":settled.tx,
        "rootBefore":settled.root_before,"rootAfter":settled.root_after,
        "escrowHandle":hex::encode(settled.escrow_handle),
        "cashAccounts":{"before":settled.accounts_before,"after":settled.accounts_after},
        "unitsAfter":{"fundingAccount":settled.source_after.funds.value,"creditorAccount":settled.recipient_after.funds.value},
        "facilityDraw":observed.cash_draw,"clearing":observed.clearing,
        "funding":observed.funding,"escrow":observed.escrow,"servicing":observed.servicing,
        "nativeNoteSettlement":{"recoveryOutput":observed.recovery_note,"retainedReceivableOutput":observed.retained_note,
            "spentInputSerial":observed.spent_input,
            "unitsOpenedByGuarantorRecoveryWallet":observed.recovered_units,
            "unitsOpenedByCreditorWallet":observed.retained_units},
    })
}

/// A claim the chain refused, with each refusal: which of the scenario's
/// guarantees it names (the first is 1), how much, and what every validator
/// answered each time it was offered.
fn refused_report(prepared: &PreparedClaim, backed: &[Backed], refusals: &[&Value]) -> Value {
    let guarantee = backed
        .iter()
        .position(|backed| backed.guaranteed.guarantee.guarantee_id == prepared.claim.guarantee_id)
        .expect("a refused claim names one of the scenario's guarantees");
    json!({
        "guarantee":guarantee + 1,
        "units":prepared.amount.value,
        "claimID":hex::encode(prepared.claim.claim_id),
        "claimCommitment":hex::encode(prepared.claim.claim_amount_commitment),
        "refusals":refusals,
    })
}
