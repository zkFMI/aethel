//! Holder-provided evidence that a whole, transferable receivable passed from
//! the issued note to the note exercised by the claim. Ordinary DeFMI note
//! transfers hide the input among ring members. The transferring wallet can
//! selectively link its consumed serial to that input without releasing its key.
use aethel_types::Commitment;
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT as G,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::Identity,
};
use defmi::{note_chain::NoteSettlementOrder, notes::note_nullifier};
use defmi_avalanche_vm::state::{id_key, State};
use merlin::Transcript;
use serde::{Deserialize, Serialize};
use zkfmi_zk::{sigma, Pedersen};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NoteAssignment {
    pub order: NoteSettlementOrder,
    pub ownership: ConsumedOwnerProof,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsumedOwnerProof {
    pub first: Commitment,
    pub second: Commitment,
    pub response: Commitment,
}

fn point(encoded: Commitment) -> Result<RistrettoPoint, String> {
    CompressedRistretto(encoded)
        .decompress()
        .ok_or_else(|| "invalid note assignment point".into())
}

fn transcript(order: Commitment, input: Commitment) -> Transcript {
    let mut t = Transcript::new(b"AETHEL:RECEIVABLE-ASSIGNMENT:v1");
    t.append_message(b"accepted-order", &order);
    t.append_message(b"input-note", &input);
    t
}

// Specialize the shared two-generator equality proof to discrete logarithms
// with no blinding term. The verifier checks both equations independently:
// P = x G and U = x N, where N is the serial recorded by Triptych.
fn unblinded_key() -> Pedersen {
    Pedersen {
        g: G,
        h: RistrettoPoint::identity(),
    }
}

impl ConsumedOwnerProof {
    pub fn prove(
        order: Commitment,
        input: Commitment,
        owner_secret: &Scalar,
    ) -> Result<Self, String> {
        if *owner_secret == Scalar::ZERO {
            return Err("invalid one-time owner secret".into());
        }
        let proof = sigma::prove_same_value(
            &unblinded_key(),
            &mut transcript(order, input),
            &G,
            &note_nullifier(owner_secret),
            &(G * owner_secret),
            &note_nullifier(&Scalar::ONE),
            owner_secret,
            &Scalar::ZERO,
            &Scalar::ZERO,
            &mut rand_core::OsRng,
        );
        Ok(Self {
            first: proof.t_first.compress().to_bytes(),
            second: proof.t_second.compress().to_bytes(),
            response: proof.z_value.to_bytes(),
        })
    }

    fn verify(
        &self,
        order: Commitment,
        input: Commitment,
        one_time: Commitment,
        nullifier: Commitment,
    ) -> Result<(), String> {
        let owner = point(one_time)?;
        let serial = point(nullifier)?;
        let proof = sigma::CrossGeneratorProof {
            t_first: point(self.first)?,
            t_second: point(self.second)?,
            z_value: Option::<Scalar>::from(Scalar::from_canonical_bytes(self.response))
                .ok_or("invalid assignment response")?,
            z_first: Scalar::ZERO,
            z_second: Scalar::ZERO,
        };
        if owner == RistrettoPoint::identity()
            || serial == RistrettoPoint::identity()
            || !sigma::verify_same_value(
                &unblinded_key(),
                &mut transcript(order, input),
                &G,
                &serial,
                &owner,
                &note_nullifier(&Scalar::ONE),
                &proof,
            )
        {
            return Err("settled serial does not belong to the guaranteed note".into());
        }
        Ok(())
    }
}

pub(crate) fn verify_chain(
    ledger: &State,
    asset: Commitment,
    issued: Commitment,
    held: Commitment,
    assignments: &[NoteAssignment],
) -> Result<(), String> {
    let mut from = issued;
    for assignment in assignments {
        let order = &assignment.order;
        let statement = order.statement()?;
        if ledger.operations.get(&id_key(&order.operation_id)) != Some(&statement)
            || order.consolidated_output.is_some()
        {
            return Err("assignment requires an accepted whole-note transfer".into());
        }
        let spend = order
            .spends
            .iter()
            .find(|s| s.asset_id == asset && s.ring.contains(&from))
            .ok_or("assignment does not spend the previous receivable")?;
        let [output] = spend.outputs.as_slice() else {
            return Err("assignment must transfer the whole receivable".into());
        };
        let prev = ledger
            .notes
            .get(&id_key(&from))
            .ok_or("unknown previous receivable")?;
        let serial = ledger
            .note_serials
            .get(&id_key(&spend.serial_point))
            .ok_or("missing accepted transfer serial")?;
        if prev.asset_id != asset
            || prev.lock_id != [0; 32]
            || spend.input_lock_id != [0; 32]
            || output.lock_id != [0; 32]
            || serial.asset_id != asset
            || serial.statement != statement
            || serial.ring_root != spend.ring_root
            || ledger
                .notes
                .get(&id_key(&output.note_id))
                .map(|n| n.output(output.note_id))
                .as_ref()
                != Some(output)
        {
            return Err("assignment differs from the confirmed note ledger".into());
        }
        // A serial names a one-time key, not a note. It identifies `from` as
        // the consumed ring member only when no other member was created
        // under that key.
        let same_key = spend.ring.iter().filter(|member| {
            ledger
                .notes
                .get(&id_key(*member))
                .is_none_or(|note| note.one_time == prev.one_time)
        });
        if same_key.count() != 1 {
            return Err("assignment ring holds another note under the same one-time key".into());
        }
        assignment
            .ownership
            .verify(statement, from, prev.one_time, spend.serial_point)?;
        from = output.note_id;
    }
    if from != held {
        return Err("guaranteed note does not lead to the holder's note".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use defmi::{
        note_chain::{note_ring_root, NoteOutput, NoteSpend},
        notes::{NoteLedger, Wallet},
    };
    use defmi_avalanche_vm::state::{NoteRecord, NoteSerialRecord};
    use rand_core::OsRng;

    const ASSET: Commitment = [7; 32];

    /// A whole receivable addressed to `wallet`, with the secret of its
    /// one-time key.
    fn note(wallet: &Wallet, blind: u64) -> (NoteOutput, Scalar) {
        let key = Pedersen::new(b"qomm:defmi:v1");
        let blinding = Scalar::from(blind);
        let note = NoteLedger::new(key.clone(), 8)
            .build_note(
                &wallet.address,
                100,
                key.commit_u64(100, &blinding),
                &blinding,
                &mut OsRng,
            )
            .unwrap();
        let secret = wallet.serial(&note.ephemeral);
        (
            NoteOutput::from_note(&note, ASSET, [0; 32]).unwrap(),
            secret,
        )
    }

    fn record(ledger: &mut State, output: &NoteOutput) {
        ledger.notes.insert(
            id_key(&output.note_id),
            NoteRecord {
                asset_id: output.asset_id,
                one_time: output.one_time,
                value_commitment: output.value_commitment,
                ephemeral: output.ephemeral,
                encrypted_opening: output.encrypted_opening.clone(),
                lock_id: output.lock_id,
            },
        );
    }

    /// Record on `ledger` the accepted order `operation`: one spend over
    /// `ring` under `secret`'s serial that left `outputs`. Returns the order
    /// with the transferor's evidence that the serial belongs to `consumed`.
    fn settle(
        ledger: &mut State,
        operation: u8,
        ring: &[&NoteOutput],
        consumed: &NoteOutput,
        secret: &Scalar,
        outputs: &[&NoteOutput],
    ) -> NoteAssignment {
        let members = ring.iter().map(|note| note.note_id).collect::<Vec<_>>();
        let spend = NoteSpend {
            asset_id: ASSET,
            ring_root: note_ring_root(ASSET, &members).unwrap(),
            ring: members,
            serial_point: note_nullifier(secret).compress().to_bytes(),
            input_lock_id: [0; 32],
            proof_digest: [9; 32],
            outputs: outputs.iter().copied().cloned().collect(),
        };
        let order = NoteSettlementOrder {
            operation_id: [operation; 32],
            nullifier: [operation + 1; 32],
            deadline: 10,
            payment_instruction_digest: [3; 32],
            market_statement_digest: [4; 32],
            dvp_proof_digest: [5; 32],
            spends: vec![spend.clone()],
            consolidated_output: None,
        };
        let statement = order.statement().unwrap();
        ledger
            .operations
            .insert(id_key(&order.operation_id), statement);
        ledger.note_serials.insert(
            id_key(&spend.serial_point),
            NoteSerialRecord {
                deadline: order.deadline,
                asset_id: ASSET,
                ring_root: spend.ring_root,
                statement,
            },
        );
        for output in ring.iter().chain(outputs).copied() {
            record(ledger, output);
        }
        let ownership = ConsumedOwnerProof::prove(statement, consumed.note_id, secret).unwrap();
        NoteAssignment { order, ownership }
    }

    /// A ledger on which a spend over `ring` under `secret`'s serial was
    /// accepted with `held` as its only output, and the transferor's evidence
    /// that the serial belongs to `issued`.
    fn transferred(
        ring: &[&NoteOutput],
        issued: &NoteOutput,
        secret: &Scalar,
        held: &NoteOutput,
    ) -> (State, NoteAssignment) {
        let mut ledger = State::default();
        let assignment = settle(&mut ledger, 1, ring, issued, secret, &[held]);
        (ledger, assignment)
    }

    #[test]
    fn a_whole_transfer_links_the_issued_note_to_the_note_it_became() {
        let (issued, secret) = note(&Wallet::new(&mut OsRng), 11);
        let (decoy, _) = note(&Wallet::new(&mut OsRng), 12);
        let (held, _) = note(&Wallet::new(&mut OsRng), 13);
        let (ledger, assignment) = transferred(&[&decoy, &issued], &issued, &secret, &held);
        let chain = [assignment];

        verify_chain(&ledger, ASSET, issued.note_id, held.note_id, &chain).unwrap();
        // The chain ends at the transfer's output and starts at the note whose
        // key the serial belongs to, not at its ring neighbour.
        assert!(verify_chain(&ledger, ASSET, issued.note_id, decoy.note_id, &chain).is_err());
        assert!(verify_chain(&ledger, ASSET, decoy.note_id, held.note_id, &chain).is_err());
        // Without the accepted transfer the held note is not the issued one.
        assert!(verify_chain(&ledger, ASSET, issued.note_id, held.note_id, &[]).is_err());
        let mut unaccepted = ledger.clone();
        unaccepted.operations.clear();
        assert!(verify_chain(&unaccepted, ASSET, issued.note_id, held.note_id, &chain).is_err());
    }

    #[test]
    fn a_ring_member_under_the_same_key_leaves_the_consumed_note_undetermined() {
        let (issued, secret) = note(&Wallet::new(&mut OsRng), 11);
        let (other, _) = note(&Wallet::new(&mut OsRng), 12);
        let (held, _) = note(&Wallet::new(&mut OsRng), 13);
        // A second note under the issued note's one-time key has the same
        // serial. A spend over both consumes one of them, and neither the
        // serial nor the ownership proof says which.
        let mut twin = issued.clone();
        twin.ephemeral = other.ephemeral;
        twin.note_id = twin.derived_id().unwrap();
        assert_eq!(twin.one_time, issued.one_time);
        assert_ne!(twin.note_id, issued.note_id);

        let (ledger, assignment) = transferred(&[&issued, &twin], &issued, &secret, &held);
        assert_eq!(
            verify_chain(&ledger, ASSET, issued.note_id, held.note_id, &[assignment]).unwrap_err(),
            "assignment ring holds another note under the same one-time key"
        );
    }

    #[test]
    fn each_transfer_in_turn_links_the_issued_note_to_its_latest_holder() {
        let (issued, first_secret) = note(&Wallet::new(&mut OsRng), 11);
        let (decoy, _) = note(&Wallet::new(&mut OsRng), 12);
        let (passed_on, second_secret) = note(&Wallet::new(&mut OsRng), 13);
        let (held, _) = note(&Wallet::new(&mut OsRng), 14);
        let mut ledger = State::default();
        let first = settle(
            &mut ledger,
            1,
            &[&decoy, &issued],
            &issued,
            &first_secret,
            &[&passed_on],
        );
        // The issued note stays on the ledger once spent, so a later spend
        // may have it in its ring.
        let second = settle(
            &mut ledger,
            11,
            &[&issued, &passed_on],
            &passed_on,
            &second_secret,
            &[&held],
        );
        let chain = |assignments: &[&NoteAssignment]| {
            let assignments = assignments.iter().copied().cloned().collect::<Vec<_>>();
            verify_chain(&ledger, ASSET, issued.note_id, held.note_id, &assignments)
        };

        chain(&[&first, &second]).unwrap();
        assert_eq!(
            chain(&[&first]).unwrap_err(),
            "guaranteed note does not lead to the holder's note"
        );
        // The second transfer has the issued note in its ring and spent
        // another note: its serial is not the issued note's.
        assert_eq!(
            chain(&[&second]).unwrap_err(),
            "settled serial does not belong to the guaranteed note"
        );
        // The transfers are followed in the order given, so both of them in
        // the wrong order stop at the same place.
        assert_eq!(
            chain(&[&second, &first]).unwrap_err(),
            "settled serial does not belong to the guaranteed note"
        );
        assert_eq!(
            chain(&[&first, &second, &second]).unwrap_err(),
            "assignment does not spend the previous receivable"
        );
    }

    #[test]
    fn a_transfer_that_splits_the_note_is_not_an_assignment() {
        let (issued, secret) = note(&Wallet::new(&mut OsRng), 11);
        let (decoy, _) = note(&Wallet::new(&mut OsRng), 12);
        let (part, _) = note(&Wallet::new(&mut OsRng), 13);
        let (rest, _) = note(&Wallet::new(&mut OsRng), 14);
        let mut ledger = State::default();
        let split = settle(
            &mut ledger,
            1,
            &[&decoy, &issued],
            &issued,
            &secret,
            &[&part, &rest],
        );
        for held in [&part, &rest] {
            assert_eq!(
                verify_chain(
                    &ledger,
                    ASSET,
                    issued.note_id,
                    held.note_id,
                    std::slice::from_ref(&split)
                )
                .unwrap_err(),
                "assignment must transfer the whole receivable"
            );
        }
    }

    #[test]
    fn confirmed_serial_is_bound_to_the_exact_prior_note_and_order() {
        let secret = Scalar::from(379u64);
        let owner = (G * secret).compress().to_bytes();
        let serial = note_nullifier(&secret).compress().to_bytes();
        let proof = ConsumedOwnerProof::prove([1; 32], [2; 32], &secret).unwrap();
        proof.verify([1; 32], [2; 32], owner, serial).unwrap();
        assert!(proof.verify([1; 32], [3; 32], owner, serial).is_err());
        assert!(proof.verify([3; 32], [2; 32], owner, serial).is_err());
        assert!(proof
            .verify(
                [1; 32],
                [2; 32],
                owner,
                note_nullifier(&Scalar::from(5u64)).compress().to_bytes()
            )
            .is_err());
    }
}
