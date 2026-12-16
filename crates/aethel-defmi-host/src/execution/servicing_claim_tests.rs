use super::aethel_tests::{apply_fields, apply_request, id, rpc_value};
use crate::{
    collateral::{GuaranteeSettlement, SuccessorFace},
    note_assignment::{ConsumedOwnerProof, NoteAssignment},
    onchain_servicing::*,
    state::{id_key, State},
};
use aethel_core::GuaranteeClaim;
use aethel_provider_sdk::{sign_provider_statement, test_support};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::scalar::Scalar;
use defmi::{
    facility::QuorumAuthorizer,
    governance::GovernanceSigner,
    note_chain::{NoteSettlementOrder, NoteSpend},
};
use defmi_avalanche_vm::state::AccountRecord;
use ed25519_dalek::SigningKey;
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
) -> Result<(), String> {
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
    )
    .unwrap();
    command(state, auth, keys, 241, ServicingAction::Activate, 21).unwrap();
}
pub(super) fn assess(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    terms: &CollectionTerms,
    provider_signer: &SigningKey,
) -> Assessment {
    let payment = commit(60, 17);
    let receipt = CreditorReceipt {
        stream_id: terms.stream_id,
        installment: 1,
        source_id: id(246),
        amount: payment,
    };
    let statement = receipt.statement(terms.digest().unwrap()).unwrap();
    let provider = state.aethel.provider(&terms.creditor_provider).unwrap();
    let signature = sign_provider_statement(
        &test_support::signer(provider_signer),
        &provider.artifact_key,
        &provider.provider_id,
        &statement,
    )
    .unwrap();
    let post = ServicingAction::Post {
        receipt,
        signature,
        proof: prove_amount(
            AmountPurpose::CreditorReceipt { statement },
            60,
            Scalar::from(17u64),
        )
        .unwrap(),
    };
    // A receipt is new work under the creditor's provider key. A suspended
    // DeFMI participant's key authorizes none, and a receipt once counted is
    // never taken back, so it is refused before it reaches the installment.
    let mut suspended = super::aethel_tests::with_suspended_participant(state);
    assert_eq!(
        command(&mut suspended, auth, keys, 243, post.clone(), 26).unwrap_err(),
        "Aethel references an inactive DeFMI participant"
    );
    command(state, auth, keys, 243, post, 26).unwrap();
    let proof = prove_amount(
        AmountPurpose::Shortfall {
            terms: terms.digest().unwrap(),
            installment: 1,
            evaluated_at: 26,
            paid: payment,
        },
        39,
        Scalar::from(11u64) - Scalar::from(17u64),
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
    )
    .unwrap();
    state
        .servicing
        .current_assessment(state, terms.stream_id)
        .unwrap()
        .unwrap()
        .clone()
}
#[allow(clippy::too_many_arguments)]
pub(super) fn claim(
    state: &mut State,
    auth: &QuorumAuthorizer,
    keys: &Signers,
    claim: &GuaranteeClaim,
    zkpi: &[u8],
    settlement: &GuaranteeSettlement,
    assessment: &Assessment,
    opening: Scalar,
    claim_value: u64,
    total_limit_commitment: [u8; 32],
    total_limit_value: u64,
    total_limit_blinding: Scalar,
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
    let remaining_value = 100u64 - 60 - claim_value;
    let remaining_blinding = Scalar::from(11u64) - Scalar::from(17u64) - opening;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let unused_limit_value = total_limit_value - claim_value;
    let unused_limit_blinding = total_limit_blinding - opening;
    let unused_limit = key
        .commit(&Scalar::from(unused_limit_value), &unused_limit_blinding)
        .compress()
        .to_bytes();
    let remaining = key
        .commit(&Scalar::from(remaining_value), &remaining_blinding)
        .compress()
        .to_bytes();
    let limit_proof = prove_claim_limit(
        statement,
        assessment.event_digest,
        claim.claim_amount_commitment,
        total_limit_commitment,
        unused_limit,
        remaining,
        ClaimLimitWitness {
            claim: claim_value,
            claim_blinding: opening,
            unused_limit: unused_limit_value,
            unused_limit_blinding,
            remaining: remaining_value as u128,
            remaining_blinding,
        },
    )
    .unwrap();
    let a = ClaimAllocation {
        installment: 1,
        amount: claim.claim_amount_commitment,
        amount_proof: prove_amount(purpose, claim_value, opening).unwrap(),
        remainder_proof: prove_amount(remainder, remaining_value, remaining_blinding).unwrap(),
    };
    let fields = vec![
        ("request", json!(claim)),
        ("zkpi", json!(BASE64.encode(zkpi))),
        ("settlement", json!(settlement)),
        ("limitProof", json!(limit_proof)),
        ("allocations", json!([a])),
    ];

    // The note the issuance named has no transfer to account for. A claim on
    // it that carries the record of one is read in full and refused.
    let transfer = NoteSettlementOrder {
        operation_id: id(250),
        nullifier: id(251),
        deadline: 30,
        payment_instruction_digest: id(252),
        market_statement_digest: id(253),
        dvp_proof_digest: id(254),
        spends: vec![NoteSpend {
            asset_id: settlement.spend.outputs[1].asset_id,
            ring: settlement.spend.ring.clone(),
            ring_root: id(255),
            serial_point: id(249),
            input_lock_id: [0; 32],
            proof_digest: id(248),
            outputs: vec![settlement.spend.outputs[1].clone()],
        }],
        consolidated_output: None,
    };
    let with_transfer = GuaranteeSettlement {
        successor_face: Some(SuccessorFace {
            assignments: vec![NoteAssignment {
                order: transfer,
                ownership: ConsumedOwnerProof {
                    first: id(245),
                    second: id(246),
                    response: id(247),
                },
            }],
            announcement: id(244),
            response: id(243),
        }),
        ..settlement.clone()
    };
    let refused = apply_fields(
        state,
        auth,
        keys,
        "defmivm.issueAethelGuaranteeClaim",
        fields
            .iter()
            .map(|(name, value)| match *name {
                "settlement" => (*name, rpc_value(&with_transfer)),
                _ => (*name, value.clone()),
            })
            .collect(),
        statement,
        28,
    )
    .unwrap_err();
    assert_eq!(refused, "unexpected successor proof for the original note");

    apply_fields(
        state,
        auth,
        keys,
        "defmivm.issueAethelGuaranteeClaim",
        fields.clone(),
        statement,
        28,
    )
    .unwrap();
    assert_eq!(
        state.servicing.books[&id_key(&id(34))].cursors[0].recovered,
        claim.claim_amount_commitment
    );

    // The public query answers with the funded guarantee as the ledger holds
    // it, so a reader decodes the draw and the recovery note with the host's
    // own record type rather than by field path.
    let answer = defmi_avalanche_vm::application::ApplicationRuntime::query(
        &crate::AethelRuntime,
        &state.clone().into_ledger().unwrap(),
        json!({"application":crate::APPLICATION_ID,"method":"guaranteeFunding",
            "guaranteeID":hex::encode(claim.guarantee_id)})
        .as_object()
        .unwrap(),
    )
    .unwrap();
    let funded: crate::collateral::FundedGuarantee =
        serde_json::from_value(answer["funding"].clone()).unwrap();
    assert_eq!(
        Some(&funded),
        state.collateral.get(&id_key(&claim.guarantee_id))
    );
    let cash_draw = funded.draw.as_ref().unwrap();
    assert_eq!(cash_draw.paid, claim.claim_amount_commitment);
    assert_eq!(cash_draw.recipient, claim.recovery_recipient_commitment);
    assert_eq!(cash_draw.statement, claim.evidence.settlement_digest);
    assert_eq!(
        funded.recovery_note,
        Some(settlement.spend.outputs[0].note_id)
    );
    assert_eq!(
        answer["claim"]["paid"],
        json!(claim.claim_amount_commitment)
    );
    assert_eq!(answer["clearing"]["status"], "consumed");

    // Approved again over the settled root, the same claim is a new
    // transaction, not a resend. The recovery it would repeat is already on
    // the installment cursor, so the shortfall its default attestation names
    // is no longer the current one, and nothing moves a second time.
    let settled = state.clone();
    let refused = apply_fields(
        state,
        auth,
        keys,
        "defmivm.issueAethelGuaranteeClaim",
        fields,
        statement,
        28,
    )
    .unwrap_err();
    assert_eq!(
        refused,
        "repayment state has changed since the shortfall was proven"
    );
    assert_eq!(*state, settled);
}
