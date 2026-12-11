//! A receivable note passed whole from the wallet it was issued to into
//! another holder's, and what the new holder needs to claim with it.
//!
//! The note moves by an ordinary note settlement. The ledger applies one on
//! its quorum's approval: it checks the ring, the locks, and that the serial
//! and the output are new, and it carries the digest of the spend proof
//! without verifying the proof. `transfer` verifies the proof before it asks
//! for the approval, as an approver would. The order's digests of a payment
//! instruction, a market statement and a delivery-versus-payment proof are
//! placeholders: the ledger requires them to be nonzero and binds them into
//! the statement the approvers sign, and a transfer between two holders has
//! none of the three.
//!
//! Only the note reaches the new holder through the ledger. The transferor
//! hands over the rest directly: the settled order with its proof of which
//! ring member the order spent, and the blinding of the face value the
//! issuance recorded.

use super::claim::{Holding, Transferred};
use super::claim_settlement::{assert_peers, note_snapshots, nullifier_snapshots};
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::{id, now, settled_root, state_root, wait_accepted};
use aethel_defmi_host::note_assignment::{ConsumedOwnerProof, NoteAssignment};
use curve25519_dalek::scalar::Scalar;
use defmi::avalanche::{AvalancheClient, AvalancheRpcClient};
use defmi::note_chain::{NoteOutput, NoteSettlementOrder, NoteSpend};
use defmi::notes::{note_nullifier, ring_for, NoteLedger, Opening, Wallet};
use rand_core::OsRng;
use serde_json::{json, Value};
use zkfmi_zk::pedersen::Pedersen;

/// How many notes the new holder asks a validator for at a time. Small, so
/// that listing the asset's notes takes several requests.
const NOTE_PAGE: u32 = 2;
/// The size of the ring the new holder proves its own spend over.
const HOLDER_RING: usize = 4;

/// A transferred receivable as its new holder has it.
pub(super) struct Received<'a> {
    wallet: &'a Wallet,
    /// The holder's own copy of the asset's notes, as a validator listed them.
    ledger: NoteLedger,
    /// The note among others of the asset: the ring the holder spends it in.
    ring: Vec<NoteOutput>,
    pub note: NoteOutput,
    pub opening: Opening,
    /// What the transferor handed over with the note.
    pub handed_over: Transferred,
    pub order: NoteSettlementOrder,
    pub receipt: Value,
    /// The transfer as every validator answers it, and what the holder read.
    pub report: Value,
}

impl Received<'_> {
    /// The note as a claim spends it, offered with the record of its transfer.
    pub fn holding(&self) -> Holding<'_> {
        Holding {
            ledger: &self.ledger,
            ring: &self.ring,
            note: &self.note,
            wallet: self.wallet,
            opening: &self.opening,
            transferred: Some(&self.handed_over),
        }
    }
}

/// Every note of `asset_id` as one validator lists them. Pages are asked for
/// until the validator says there are no more, and every page must have been
/// answered at `root`.
fn list_notes(client: &AvalancheRpcClient, asset_id: [u8; 32], root: &Value) -> Vec<NoteOutput> {
    let mut listed = Vec::new();
    let mut after = None;
    loop {
        let page = client
            .note_page(asset_id, after, NOTE_PAGE)
            .expect("list the asset's notes");
        assert_eq!(
            json!(hex::encode(page.state_root)),
            *root,
            "every page of notes must be answered in the state the transfer left"
        );
        listed.extend(page.notes);
        match page.next {
            Some(last) => after = Some(last),
            None => return listed,
        }
    }
}

/// Pass receivable note `index` whole from the wallet the CSD issued it to
/// into `to`, and read it back as `to` would: require the settlement on every
/// validator, list the asset's notes from one of them, and open the one
/// addressed to `to`.
pub(super) fn transfer<'a>(
    net: &Network,
    notes: &IssuedNotes,
    index: usize,
    to: &'a Wallet,
) -> Received<'a> {
    let peers = &net.peers;
    let client = &peers[0];
    let fixtures = &notes.receivable_note_fixtures;
    let source = &fixtures.notes[index];
    let asset_id = source.output.asset_id;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let unlocked = [0_u8; 32];

    // The transferor proves its spend over the four notes the CSD issued, and
    // sends the whole face to the new holder as one note.
    let ring = (0..fixtures.notes.len()).collect::<Vec<_>>();
    let operation_id = id(0xe9);
    let spend = fixtures
        .ledger
        .build_spend(
            &ring,
            index,
            &source.opening,
            &key.g,
            &Scalar::ZERO,
            &[(to.address, source.opening.value)],
            &operation_id,
            &mut OsRng,
        )
        .expect("the holder's wallet spends the note it was issued");
    let projected = NoteSpend::from_verified(
        &fixtures.ledger,
        &ring,
        &spend.proof,
        &spend.notes,
        asset_id,
        &vec![unlocked; ring.len()],
        unlocked,
        &[unlocked],
        &operation_id,
        &mut OsRng,
    )
    .expect("the spend proof must verify before the transfer is approved");
    assert_eq!(
        projected.ring,
        notes
            .receivable_ring
            .iter()
            .map(|note| note.note_id)
            .collect::<Vec<_>>(),
        "the transfer must be proved over the notes the CSD issued"
    );
    let serial = note_nullifier(&source.opening.serial).compress().to_bytes();
    assert_eq!(
        projected.serial_point, serial,
        "the transfer must consume the issued note's own serial"
    );
    let [output] = projected.outputs.as_slice() else {
        panic!("the transfer must leave exactly one note");
    };
    let output = output.clone();
    let order = NoteSettlementOrder {
        operation_id,
        nullifier: id(0xea),
        deadline: now() + 3_600,
        payment_instruction_digest: id(0xeb),
        market_statement_digest: id(0xec),
        dvp_proof_digest: id(0xed),
        spends: vec![projected],
        consolidated_output: None,
    };
    let statement = order.statement().unwrap();

    let root_before = settled_root(peers, "before the transfer");
    let serial_before = nullifier_snapshots(peers, serial);
    assert_peers(
        "the issued note's serial before the transfer",
        &serial_before,
        &root_before,
    );
    assert_eq!(
        serial_before[0]["spent"], false,
        "the issued note must be unspent before its transfer"
    );

    let parent = state_root(client);
    let approvers = net
        .keys
        .iter()
        .take(3)
        .map(|(node, signer)| (node.clone(), signer.clone()))
        .collect();
    let approval = net
        .authorizer
        .approve(statement, parent, &approvers)
        .unwrap();
    let tx_id = client
        .issue_note_settlement(&order, &approval, parent)
        .expect("offer the transfer");
    let receipt = wait_accepted(
        client,
        &json!({ "txID": tx_id }),
        "defmivm.issueNoteSettlement",
    );
    let root = settled_root(peers, "after the transfer");
    assert_eq!(root, receipt["afterRoot"]);
    let serial_after = nullifier_snapshots(peers, serial);
    assert_peers(
        "the issued note's serial after the transfer",
        &serial_after,
        &root,
    );
    assert_eq!(
        serial_after[0]["spent"], true,
        "the transfer must have consumed the issued note"
    );
    let output_note = note_snapshots(peers, output.note_id);
    assert_peers("the transferred note", &output_note, &root);
    for (field, expected) in [
        ("assetID", output.asset_id),
        ("oneTime", output.one_time),
        ("valueCommitment", output.value_commitment),
        ("lockID", unlocked),
    ] {
        assert_eq!(
            output_note[0][field],
            hex::encode(expected),
            "the ledger must hold the transferred note's {field} as the order gave it"
        );
    }

    // The new holder learns of its note from the ledger alone. It lists the
    // asset's notes from a validator other than the one the transfer was
    // handed to, and its wallet opens the one addressed to it.
    let listed = list_notes(&peers[peers.len() - 1], asset_id, &root);
    let mut expected_ids = notes
        .receivable_ring
        .iter()
        .map(|note| note.note_id)
        .chain([output.note_id])
        .collect::<Vec<_>>();
    expected_ids.sort_unstable();
    let mut listed_ids = listed.iter().map(|note| note.note_id).collect::<Vec<_>>();
    listed_ids.sort_unstable();
    assert_eq!(
        listed_ids, expected_ids,
        "the listing must be the four issued notes and the transferred one, each once"
    );
    let mut ledger = NoteLedger::new(key.clone(), fixtures.ledger.bits);
    for note in &listed {
        ledger.add(note.to_note().expect("a listed note is canonical"));
    }
    let opened = ledger.scan(to, &key);
    let [(held, opening)] = opened.as_slice() else {
        panic!(
            "the new holder's wallet must open exactly one of the listed notes, not {}",
            opened.len()
        );
    };
    let (held, opening) = (*held, *opening);
    assert_eq!(
        listed[held].note_id, output.note_id,
        "the note the new holder opens must be the one the transfer left"
    );
    assert_eq!(
        opening.value, source.opening.value,
        "the new holder must open the whole face value"
    );
    let holder_ring = ring_for(listed.len(), held, HOLDER_RING, 0x5eed)
        .expect("the asset has enough notes for the holder's ring")
        .into_iter()
        .map(|member| listed[member].clone())
        .collect::<Vec<_>>();

    let ownership =
        ConsumedOwnerProof::prove(statement, source.output.note_id, &source.opening.serial)
            .expect("the transferor proves which note its order spent");
    let report = json!({
        "tx":receipt,
        "operationID":hex::encode(order.operation_id),
        "statement":hex::encode(statement),
        "issuedNoteID":hex::encode(source.output.note_id),
        "ring":order.spends[0].ring.iter().map(hex::encode).collect::<Vec<_>>(),
        "serialPoint":hex::encode(serial),
        "transferredNoteID":hex::encode(output.note_id),
        "serialBefore":serial_before,"serialAfter":serial_after,
        "transferredNote":output_note,
        "holderWallet":{
            "listedFromValidator":peers.len() - 1,"pageSize":NOTE_PAGE,
            "listedNoteIDs":listed.iter().map(|note| hex::encode(note.note_id)).collect::<Vec<_>>(),
            "openedNoteID":hex::encode(listed[held].note_id),"unitsOpened":opening.value,
            "claimRing":holder_ring.iter().map(|note| hex::encode(note.note_id)).collect::<Vec<_>>()},
    });
    Received {
        wallet: to,
        ledger,
        ring: holder_ring,
        note: output,
        opening,
        handed_over: Transferred {
            assignments: vec![NoteAssignment {
                order: order.clone(),
                ownership,
            }],
            issued_blinding: source.opening.blinding,
        },
        order,
        receipt,
        report,
    }
}
