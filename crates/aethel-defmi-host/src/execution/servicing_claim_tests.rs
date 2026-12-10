use super::aethel_tests::{apply_fields, apply_request, id};
use crate::{
    onchain_servicing::*,
    state::{id_key, State},
};
use aethel_core::GuaranteeClaim;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::scalar::Scalar;
use defmi::{facility::QuorumAuthorizer, governance::GovernanceSigner};
use defmi_avalanche_vm::state::AccountRecord;
use serde_json::json;
use std::collections::BTreeMap;
use zkfmi_zk::pedersen::Pedersen;

type Signers = BTreeMap<String, GovernanceSigner>;
fn commit(value: u64, blind: u64) -> [u8; 32] {
    Pedersen::new(b"qomm:defmi:v1")
        .commit_u64(value, &Scalar::from(blind))
        .compress()
        .to_bytes()
}
pub(super) fn contract() -> CollectionTerms {
    CollectionTerms {
        stream_id: id(34),
        creditor_provider: id(31),
        commercial_terms_digest: id(38),
        installments: vec![Installment {
            due_at: 22,
            collection_handle: id(243),
            due_commitment: commit(100, 11),
        }],
        grace_seconds: 1,
        cure_seconds: 1,
        default_after_missed: 1,
    }
}
fn command(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    op: u8,
    action: ServicingAction,
    now: u64,
) {
    let cmd = ServicingCommand {
        operation_id: id(op),
        action,
    };
    apply_request(
        state,
        auth,
        keys,
        "defmivm.issueAethelServicing",
        &cmd,
        cmd.statement().unwrap(),
        now,
    )
    .unwrap();
}
pub(super) fn register(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    terms: &CollectionTerms,
) {
    state.accounts.insert(
        id_key(&id(243)),
        AccountRecord {
            asset_id: id(20),
            commitment: commit(0, 8),
            sequence: 0,
        },
    );
    let proof = prove_amount(
        AmountPurpose::Due {
            terms: terms.digest().unwrap(),
            installment: 1,
        },
        100,
        Scalar::from(11u64),
    )
    .unwrap();
    command(
        state,
        auth,
        keys,
        240,
        ServicingAction::Register {
            terms: terms.clone(),
            due_proofs: vec![proof],
        },
        21,
    );
    command(state, auth, keys, 241, ServicingAction::Activate, 21);
}
pub(super) fn assess(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    terms: &CollectionTerms,
) -> Assessment {
    let proof = prove_amount(
        AmountPurpose::Shortfall {
            terms: terms.digest().unwrap(),
            installment: 1,
            evaluated_at: 26,
            paid: [0; 32],
        },
        99,
        Scalar::from(11u64),
    )
    .unwrap();
    command(
        state,
        auth,
        keys,
        242,
        ServicingAction::Assess {
            stream: terms.stream_id,
            evaluated_at: 26,
            shortfalls: vec![ShortfallProof {
                installment: 1,
                proof,
            }],
        },
        26,
    );
    state
        .servicing
        .current_assessment(state, terms.stream_id)
        .unwrap()
        .unwrap()
        .clone()
}
pub(super) fn claim(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    claim: &GuaranteeClaim,
    zkpi: &[u8],
    assessment: &Assessment,
    opening: Scalar,
) {
    let statement = claim.statement().unwrap();
    let purpose = AmountPurpose::ClaimAllocation {
        claim: statement,
        event: assessment.event_digest,
        installment: 1,
    };
    let remainder = AmountPurpose::ClaimRemainder {
        claim: statement,
        event: assessment.event_digest,
        installment: 1,
    };
    let a = ClaimAllocation {
        installment: 1,
        amount: claim.claim_amount_commitment,
        amount_proof: prove_amount(purpose, 100, opening).unwrap(),
        remainder_proof: prove_amount(remainder, 0, Scalar::from(11u64) - opening).unwrap(),
    };
    apply_fields(
        state,
        auth,
        keys,
        "defmivm.issueAethelGuaranteeClaim",
        vec![
            ("request", json!(claim)),
            ("zkpi", json!(BASE64.encode(zkpi))),
            ("allocations", json!([a])),
        ],
        statement,
        28,
    )
    .unwrap();
    assert_eq!(
        state.servicing.books[&id_key(&id(34))].cursors[0].recovered,
        claim.claim_amount_commitment
    );
}
