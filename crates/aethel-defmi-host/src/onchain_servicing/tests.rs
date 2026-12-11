use super::*;
use aethel_core::{GuaranteeClaim, SettlementEvidence};
use curve25519_dalek::scalar::Scalar;
use defmi_avalanche_vm::state::AccountRecord;
use zkfmi_zk::pedersen::Pedersen;

pub(super) fn commitment(units: u64, blinding: u64) -> Commitment {
    Pedersen::new(b"qomm:defmi:v1")
        .commit_u64(units, &Scalar::from(blinding))
        .compress()
        .to_bytes()
}

pub(super) fn book() -> CollectionBook {
    CollectionBook {
        terms: CollectionTerms {
            stream_id: [2; 32],
            commercial_terms_digest: [3; 32],
            creditor_provider: [4; 32],
            installments: vec![Installment {
                due_at: 100,
                collection_handle: [5; 32],
                due_commitment: commitment(40, 17),
            }],
            grace_seconds: 2,
            cure_seconds: 3,
            default_after_missed: 1,
        },
        cursors: vec![CollectionCursor {
            sequence: 0,
            balance: commitment(0, 9),
            paid: commitment(10, 3),
            recovered: commitment(5, 2),
        }],
        assessment: None,
    }
}

#[test]
fn native_sequence_cure_window_and_late_postings_invalidate_the_assessment() {
    let book = book();
    let mut state = State::default();
    state.accounts.insert(
        id_key(&[5; 32]),
        AccountRecord {
            asset_id: [8; 32],
            sequence: 0,
            commitment: book.cursors[0].balance,
        },
    );
    assert!(book.assessment_at(&state, &[1], 104).is_err());
    let assessment = book.assessment_at(&state, &[1], 105).unwrap();
    let mut tracked = book.clone();
    tracked.assessment = Some(assessment);
    state.servicing.books.insert(id_key(&[2; 32]), tracked);
    assert!(state
        .servicing
        .current_assessment(&state, [2; 32])
        .unwrap()
        .is_some());
    state.accounts.get_mut(&id_key(&[5; 32])).unwrap().sequence = 1;
    assert!(state.servicing.current_assessment(&state, [2; 32]).is_err());
    state.accounts.get_mut(&id_key(&[5; 32])).unwrap().sequence = 0;
    state
        .servicing
        .books
        .get_mut(&id_key(&[2; 32]))
        .unwrap()
        .cursors[0]
        .paid = commitment(40, 7);
    assert!(state.servicing.current_assessment(&state, [2; 32]).is_err());
}

#[test]
fn claim_is_limited_by_payments_and_prior_recoveries() {
    let mut book = book();
    let event = [12; 32];
    book.assessment = Some(Assessment {
        evaluated_at: 105,
        missed: vec![1],
        event_digest: event,
        reason_digest: [13; 32],
    });
    let claim = GuaranteeClaim {
        operation_id: [20; 32],
        claim_id: [21; 32],
        guarantee_id: [22; 32],
        issuance_id: [23; 32],
        default_attestation_id: [24; 32],
        claim_amount_commitment: commitment(25, 5),
        recovery_recipient_commitment: [25; 32],
        evidence: SettlementEvidence {
            rail_id: [26; 32],
            instruction_digest: [27; 32],
            settlement_digest: [28; 32],
            proof_digest: Some([29; 32]),
        },
        claimed_at: 107,
    };
    let statement = claim.statement().unwrap();
    let allocation = ClaimAllocation {
        installment: 1,
        amount: claim.claim_amount_commitment,
        amount_proof: prove_amount(
            AmountPurpose::ClaimAllocation {
                claim: statement,
                event,
                installment: 1,
            },
            25,
            Scalar::from(5u64),
        )
        .unwrap(),
        remainder_proof: prove_amount(
            AmountPurpose::ClaimRemainder {
                claim: statement,
                event,
                installment: 1,
            },
            0,
            Scalar::from(7u64),
        )
        .unwrap(),
    };
    let unused_limit = commitment(0, 6);
    let total_limit = commitment(25, 11);
    let remaining = commitment(0, 7);
    let limit_proof = prove_claim_limit(
        statement,
        event,
        claim.claim_amount_commitment,
        total_limit,
        unused_limit,
        remaining,
        ClaimLimitWitness {
            claim: 25,
            claim_blinding: Scalar::from(5u64),
            unused_limit: 0,
            unused_limit_blinding: Scalar::from(6u64),
            remaining: 0,
            remaining_blinding: Scalar::from(7u64),
        },
    )
    .unwrap();
    assert!(book
        .allocate_claim(&claim, &[], total_limit, unused_limit, &limit_proof)
        .is_err());
    assert_eq!(
        book.allocate_claim(
            &claim,
            std::slice::from_ref(&allocation),
            total_limit,
            unused_limit,
            &limit_proof
        )
        .unwrap(),
        remaining
    );
    assert_eq!(book.cursors[0].recovered, commitment(30, 7));
    let paid = book.clone();
    assert!(book
        .allocate_claim(
            &claim,
            &[allocation],
            total_limit,
            unused_limit,
            &limit_proof
        )
        .is_err());
    assert_eq!(book, paid);
}

#[test]
fn only_the_contract_creditor_can_post_a_source_once() {
    use aethel_provider_sdk::{
        sign_provider_statement, test_support, ProviderCapability, ProviderDefinition,
        ProviderStatus,
    };
    use defmi::participant::{
        ParticipantKeys, ParticipantRecord, ParticipantRole, ParticipantStatus, PurposeKey,
    };
    use ed25519_dalek::SigningKey;
    let mut state = State::default();
    let book = book();
    let stream = book.terms.stream_id;
    let creditor = book.terms.creditor_provider;
    let signing = SigningKey::from_bytes(&[37; 32]);
    let record = test_support::key_record(&signing, [17; 32], 1);
    // The creditor's provider entry is the current quote-key epoch of its
    // active DeFMI participant, as provider registration leaves it.
    let quote = PurposeKey {
        public_key: signing.verifying_key().to_bytes(),
        pq_public_key: record.pq_public_key().unwrap().to_vec(),
        epoch: 1,
    };
    state.participant_registry.participants.insert(
        id_key(&[17; 32]),
        ParticipantRecord {
            participant_id: [17; 32],
            legal_entity_credential_commitment: [18; 32],
            credential_issuer_id: [19; 32],
            credential_scheme_digest: [20; 32],
            jurisdiction: "SG".into(),
            roles: [ParticipantRole::Servicer].into_iter().collect(),
            keys: ParticipantKeys {
                admin: quote.clone(),
                settlement: quote.clone(),
                quote: quote.clone(),
                mpc_input: quote.clone(),
                emergency: quote,
            },
            policy_digest: [21; 32],
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ParticipantStatus::Active,
        },
    );
    state.aethel.providers.insert(
        id_key(&creditor),
        ProviderDefinition {
            provider_id: creditor,
            participant_id: [17; 32],
            capabilities: [ProviderCapability::Servicer].into_iter().collect(),
            public_key: signing.verifying_key().to_bytes(),
            artifact_key: record.clone(),
            policy_registry_digest: [45; 32],
            guarantee_authority: None,
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    );
    let receipt = CreditorReceipt {
        stream_id: stream,
        installment: 1,
        source_id: [61; 32],
        amount: commitment(30, 6),
    };
    let statement = receipt.statement(book.terms.digest().unwrap()).unwrap();
    let signature = sign_provider_statement(
        &test_support::signer(&signing),
        &record,
        &creditor,
        &statement,
    )
    .unwrap();
    let proof = prove_amount(
        AmountPurpose::CreditorReceipt { statement },
        30,
        Scalar::from(6u64),
    )
    .unwrap();
    state.servicing.books.insert(id_key(&stream), book);
    let original = state.servicing.clone();
    let mut bad = signature.clone();
    bad[0] ^= 1;
    assert!(apply(
        &mut state,
        ServicingAction::Post {
            receipt: receipt.clone(),
            signature: bad,
            proof: proof.clone()
        },
        105
    )
    .is_err());
    assert_eq!(state.servicing, original);
    let signed = ServicingAction::Post {
        receipt,
        signature,
        proof,
    };
    // Once the participant has rotated its quote key, the key its provider
    // entry still holds signs nothing new.
    let mut rotated = state.clone();
    rotated
        .participant_registry
        .participants
        .get_mut(&id_key(&[17; 32]))
        .unwrap()
        .keys
        .quote
        .public_key = SigningKey::from_bytes(&[38; 32]).verifying_key().to_bytes();
    assert_eq!(
        apply(&mut rotated, signed.clone(), 106).unwrap_err(),
        "Aethel provider no longer matches its active participant key epoch"
    );
    assert_eq!(rotated.servicing, original);
    apply(&mut state, signed.clone(), 106).unwrap();
    assert_eq!(
        state.servicing.books[&id_key(&stream)].cursors[0].paid,
        commitment(40, 9)
    );
    let posted = state.servicing.clone();
    assert!(apply(&mut state, signed, 107).is_err());
    assert_eq!(state.servicing, posted);
}
