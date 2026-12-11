use super::network::Network;
use super::registry::Registered;
use super::{id, now};
use super::{native_notes, support};
use aethel_defmi_host::collateral::CashLock;
use rand_core::OsRng;
use serde_json::Value;

pub struct IssuedNotes {
    pub csd_receipt: Value,
    pub cash_note_fixtures: native_notes::CsdNoteFixtureSet,
    pub cash_note_receipts: Vec<Value>,
    pub cash_ring: Vec<defmi::note_chain::NoteOutput>,
    pub capital_locked_output: defmi::note_chain::NoteOutput,
    pub capital_lock_receipt: Value,
    pub member_locked_output: defmi::note_chain::NoteOutput,
    pub member_lock_receipt: Value,
    pub receivable_note_fixtures: native_notes::CsdNoteFixtureSet,
    /// The four receivable notes as the CSD issued them, in ring order.
    pub receivable_ring: Vec<defmi::note_chain::NoteOutput>,
    pub receivable_note_receipts: Vec<Value>,
}

/// `receivable_faces` are the face values of the four receivable notes the CSD
/// issues. A scenario issues its receivables from the first of them; the rest
/// complete the ring.
pub fn issue_notes(
    net: &Network,
    registered: &Registered,
    receivable_faces: [u64; 4],
) -> IssuedNotes {
    let Registered {
        provider_id,
        cash_asset_id,
        receivable_asset_id,
        ..
    } = *registered;

    let mut native_submit = |method: &str, params: Value, statement: [u8; 32]| {
        net.submit_native(method, params, statement)
    };
    let mut note_rng = OsRng;
    let csd = native_notes::CsdIssuerKeys::new(
        &[cash_asset_id, receivable_asset_id],
        now(),
        4_102_444_800,
        &mut note_rng,
    )
    .unwrap();
    let csd_receipt = csd.register(&mut native_submit).unwrap();
    let csd_pq = csd.pq_signer();
    // The Triptych V2 proof ring must be a power of two; the fourth note is a
    // real CSD-issued decoy so both cash locks share a canonical 4-note ring.
    let cash_note_values = [100, 100, 100, 100];
    let cash_note_evidence = cash_note_values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            support::receivable_note::fixture_evidence_digest(
                format!("cash-note-{index}").as_bytes(),
                cash_asset_id,
                *value,
            )
        })
        .collect::<Vec<_>>();
    let cash_note_fixtures = support::receivable_note::issue_notes(
        cash_asset_id,
        csd.definition.issuer_id,
        32,
        &cash_note_values,
        &cash_note_evidence,
        now(),
        &csd.ed25519,
        &csd_pq,
        &mut note_rng,
    )
    .unwrap();
    let cash_note_receipts =
        native_notes::submit_csd_issuances(&cash_note_fixtures, &mut native_submit).unwrap();
    let capital_lock = CashLock {
        operation_id: id(0x71),
        asset_id: cash_asset_id,
        input_note: cash_note_fixtures.notes[0].output.note_id,
        participant_id: None,
        deadline: now() + 600,
    };
    let (cash_ring, capital_locked_output, capital_lock_receipt) = native_notes::issue_cash_lock(
        &cash_note_fixtures,
        0,
        &capital_lock,
        native_notes::capital_lock_tag(),
        &cash_note_fixtures.notes[0].wallet,
        now(),
        &mut native_submit,
        &mut note_rng,
    )
    .unwrap();
    let member_lock = CashLock {
        operation_id: id(0x72),
        asset_id: cash_asset_id,
        input_note: cash_note_fixtures.notes[1].output.note_id,
        participant_id: Some(provider_id),
        deadline: now() + 600,
    };
    let (_, member_locked_output, member_lock_receipt) = native_notes::issue_cash_lock(
        &cash_note_fixtures,
        1,
        &member_lock,
        native_notes::default_fund_lock_tag(provider_id),
        &cash_note_fixtures.notes[1].wallet,
        now(),
        &mut native_submit,
        &mut note_rng,
    )
    .unwrap();
    assert_eq!(cash_ring.len(), cash_note_fixtures.notes.len());

    // The receivable ring obeys the same rule as the cash ring: four real
    // CSD-issued notes, never a ring of three.
    let receivable_note_values = receivable_faces;
    let receivable_note_evidence = receivable_note_values
        .iter()
        .enumerate()
        .map(|(index, value)| {
            support::receivable_note::fixture_evidence_digest(
                format!("receivable-note-{index}").as_bytes(),
                receivable_asset_id,
                *value,
            )
        })
        .collect::<Vec<_>>();
    let receivable_note_fixtures = support::receivable_note::issue_notes(
        receivable_asset_id,
        csd.definition.issuer_id,
        32,
        &receivable_note_values,
        &receivable_note_evidence,
        now(),
        &csd.ed25519,
        &csd_pq,
        &mut note_rng,
    )
    .unwrap();
    let receivable_note_receipts =
        native_notes::submit_csd_issuances(&receivable_note_fixtures, &mut native_submit).unwrap();
    let receivable_ring = receivable_note_fixtures.outputs();
    IssuedNotes {
        csd_receipt,
        cash_note_fixtures,
        cash_note_receipts,
        cash_ring,
        capital_locked_output,
        capital_lock_receipt,
        member_locked_output,
        member_lock_receipt,
        receivable_note_fixtures,
        receivable_ring,
        receivable_note_receipts,
    }
}
