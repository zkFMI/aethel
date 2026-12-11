//! The proof that the note a claim spends carries the face value of the note
//! its issuance named, when a transfer has given it a new blinding.

use super::SuccessorFace;
use aethel_types::Commitment;
use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
use zkfmi_zk::{sigma, Pedersen};

const INTENT: Commitment = [3; 32];
const ISSUED: Commitment = [1; 32];
const HELD: Commitment = [2; 32];
const OTHER: Commitment = [5; 32];
const NOT_THE_FACE: &str = "successor note does not carry the issued face value";
const NOT_THE_OPENING: &str = "successor face does not match the issuance";

fn key() -> Pedersen {
    Pedersen::new(b"qomm:defmi:v1")
}

fn commitment(value: u64, blinding: u64) -> Commitment {
    key()
        .commit_u64(value, &Scalar::from(blinding))
        .compress()
        .to_bytes()
}

/// The issued note commits to 100 under blinding 11, and the note a transfer
/// left commits to 100 under blinding 29.
fn issued() -> Commitment {
    commitment(100, 11)
}
fn held() -> Commitment {
    commitment(100, 29)
}
fn reblinding() -> Scalar {
    Scalar::from(29u64) - Scalar::from(11u64)
}

fn proof() -> SuccessorFace {
    SuccessorFace::prove(
        INTENT,
        [ISSUED, HELD],
        [issued(), held()],
        reblinding(),
        Vec::new(),
    )
    .unwrap()
}

#[test]
fn a_reblinded_note_of_the_issued_face_is_accepted() {
    proof()
        .verify(INTENT, [ISSUED, HELD], [issued(), held()])
        .unwrap();
}

#[test]
fn the_proof_serves_one_claim_and_one_pair_of_notes() {
    let proof = proof();
    let values = [issued(), held()];
    assert_eq!(
        proof.verify([4; 32], [ISSUED, HELD], values).unwrap_err(),
        NOT_THE_FACE,
        "another claim's intent"
    );
    for notes in [[HELD, ISSUED], [ISSUED, OTHER], [OTHER, HELD]] {
        assert_eq!(
            proof.verify(INTENT, notes, values).unwrap_err(),
            NOT_THE_FACE,
            "notes {notes:?}"
        );
    }
}

#[test]
fn the_proof_does_not_carry_over_to_another_amount() {
    let proof = proof();
    for values in [
        [issued(), commitment(101, 29)],
        [commitment(99, 11), held()],
        [held(), issued()],
    ] {
        assert_eq!(
            proof.verify(INTENT, [ISSUED, HELD], values).unwrap_err(),
            NOT_THE_FACE,
            "values {values:?}"
        );
    }
}

#[test]
fn no_proof_is_made_unless_the_reblinding_accounts_for_the_whole_difference() {
    let refused = |values: [Commitment; 2], difference: Scalar| {
        SuccessorFace::prove(INTENT, [ISSUED, HELD], values, difference, Vec::new()).unwrap_err()
    };
    // The held note is worth one unit more than the issued one.
    assert_eq!(
        refused([issued(), commitment(101, 29)], reblinding()),
        NOT_THE_OPENING
    );
    // The amounts agree and the holder was handed the wrong blinding.
    assert_eq!(
        refused([issued(), held()], reblinding() + Scalar::ONE),
        NOT_THE_OPENING
    );
}

/// A holder who skips `prove` and answers the challenge for a note worth one
/// unit more is answering for a difference that is not a multiple of the
/// blinding generator, and the verifier's equation does not close.
#[test]
fn a_response_made_for_a_note_of_another_amount_is_refused() {
    let key = key();
    let larger = commitment(101, 29);
    let point = |encoded: Commitment| CompressedRistretto(encoded).decompress().unwrap();
    let difference = point(larger) - point(issued());
    let forged = sigma::prove_zero_opening(
        &key,
        &mut SuccessorFace::transcript(INTENT, ISSUED, HELD),
        &difference,
        &reblinding(),
        &mut rand_core::OsRng,
    );
    let forged = SuccessorFace {
        assignments: Vec::new(),
        announcement: forged.t.compress().to_bytes(),
        response: forged.z_blinding.to_bytes(),
    };
    assert_eq!(
        forged
            .verify(INTENT, [ISSUED, HELD], [issued(), larger])
            .unwrap_err(),
        NOT_THE_FACE
    );
    // The same construction for the honest difference is exactly `prove`.
    let honest = point(held()) - point(issued());
    let honest = sigma::prove_zero_opening(
        &key,
        &mut SuccessorFace::transcript(INTENT, ISSUED, HELD),
        &honest,
        &reblinding(),
        &mut rand_core::OsRng,
    );
    SuccessorFace {
        assignments: Vec::new(),
        announcement: honest.t.compress().to_bytes(),
        response: honest.z_blinding.to_bytes(),
    }
    .verify(INTENT, [ISSUED, HELD], [issued(), held()])
    .unwrap();
}
