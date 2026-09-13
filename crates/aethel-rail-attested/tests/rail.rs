//! The attested rail and the attested qualification port, driven through the
//! Aethel book: a guarantee backed by an operator-recorded hold, a quote
//! backed by a reservation, an issuance settled by an operator attestation, a
//! release, a claim after default, and an anonymous line opened with an
//! issuer-signed qualification. No zkFMI crate is linked.

use std::collections::BTreeSet;

use aethel_core::{
    AethelBook, AethelError, ConfidentialArtifact, CreditDecision, DefaultAttestation,
    FundingBacking, FundingQuote, GuaranteeAuthority, GuaranteeBacking, GuaranteeClaim,
    GuaranteeCommitment, GuaranteeRelease, GuaranteeStatus, LossLayer, ProviderCapability,
    ProviderDefinition, ProviderStatus, Qualification, ReceivableIssuance, ReceivableSeries,
    ReceivableStatus, RegisterProvider, RegisterSeries, RegisterStream, SeriesPolicy,
    SettlementRail, StreamState, StreamStatus, StreamTransition, SubjectKind,
};
use aethel_provider_sdk::{test_support as provider_fixture, SignedArtifact};
use aethel_rail_attested::{
    sign, AttestedQualification, AttestedRail, HoldRecord, HoldStatus, IssuerKey, Operator,
    OperatorStatus, QualificationAttestation, RailError, RecordHold, RecordReservation,
    RegisterIssuerKey, RegisterOperator, ReservationRecord, ReservationStatus, SettledAction,
    SettlementAttestation,
};
use ed25519_dalek::SigningKey;

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&id(seed))
}

fn sign_artifact<A: SignedArtifact>(artifact: &mut A, key: &SigningKey) {
    let participant = [artifact.provider_id()[0] + 40; 32];
    aethel_provider_sdk::sign_artifact(
        artifact,
        &provider_fixture::signer(key),
        &provider_fixture::key_record(key, participant, 1),
    )
    .unwrap();
}

const DEPLOYMENT: [u8; 32] = [0xd0; 32];
const OPERATOR: u8 = 200;
const ATTESTOR: u8 = 1;
const ASSESSOR: u8 = 2;
const GUARANTOR: u8 = 3;
const FUNDER: u8 = 4;
const ISSUER: u8 = 5;
const SERVICER: u8 = 6;
const KIND: [u8; 32] = [0x1d; 32];

fn provider(
    byte: u8,
    capabilities: &[ProviderCapability],
    rail: &AttestedRail,
) -> RegisterProvider {
    let key = signer(100 + byte);
    RegisterProvider {
        operation_id: id(10 + byte),
        provider: ProviderDefinition {
            provider_id: id(byte),
            participant_id: id(byte + 40),
            capabilities: capabilities.iter().copied().collect::<BTreeSet<_>>(),
            public_key: key.verifying_key().to_bytes(),
            artifact_key: provider_fixture::key_record(&key, id(byte + 40), 1),
            policy_registry_digest: id(byte + 80),
            guarantee_authority: capabilities
                .contains(&ProviderCapability::Guarantor)
                .then_some(GuaranteeAuthority {
                    rail_id: rail.rail_id(),
                    authority_id: id(43),
                }),
            valid_from: 1,
            valid_until: 100_000,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    }
}

fn rail_with_operator() -> AttestedRail {
    let mut rail = AttestedRail::new(&DEPLOYMENT);
    rail.register_operator(RegisterOperator {
        operation_id: id(201),
        operator: Operator {
            operator_id: id(OPERATOR),
            public_key: signer(OPERATOR).verifying_key().to_bytes(),
            valid_from: 1,
            valid_until: 100_000,
            status: OperatorStatus::Active,
        },
    })
    .unwrap();
    rail
}

fn stream_state() -> StreamState {
    StreamState {
        stream_id: id(20),
        kind_digest: KIND,
        payer_commitment: id(21),
        payee_commitment: id(22),
        settlement_asset_id: id(23),
        source_domain_digest: id(24),
        terms_digest: id(25),
        event_root: id(26),
        accrued_commitment: id(27),
        paid_commitment: [0; 32],
        eligible_commitment: id(28),
        pledged_commitment: [0; 32],
        as_of: 40,
        version: 1,
        status: StreamStatus::Active,
    }
}

fn kyb() -> Qualification {
    Qualification {
        namespace: "jp.kyb".into(),
        predicate_digest: id(130),
    }
}

fn policy(guarantee: bool, funding: bool, confidential: bool) -> SeriesPolicy {
    SeriesPolicy {
        requires_credit_decision: true,
        requires_guarantee: guarantee,
        requires_funding_reservation: funding,
        requires_confidential_subject: confidential,
        subject_kind: SubjectKind::LegalEntity,
        required_qualifications: if confidential {
            vec![kyb()]
        } else {
            Vec::new()
        },
        accepted_issuer_namespace_digest: None,
        accepted_stream_kind: Some(KIND),
        allow_secondary_transfer: true,
        eligibility_policy_digest: id(37),
        claim_policy_digest: id(38),
    }
}

/// Book with attestor, assessor, guarantor, funder, issuer and servicer, one
/// stream and one series under `policy`.
fn book(rail: &AttestedRail, policy: SeriesPolicy) -> AethelBook {
    let mut book = AethelBook::default();
    for (byte, capabilities) in [
        (ATTESTOR, vec![ProviderCapability::StreamAttestor]),
        (ASSESSOR, vec![ProviderCapability::CreditAssessor]),
        (GUARANTOR, vec![ProviderCapability::Guarantor]),
        (FUNDER, vec![ProviderCapability::LiquidityProvider]),
        (ISSUER, vec![ProviderCapability::CredentialIssuer]),
        (SERVICER, vec![ProviderCapability::Servicer]),
    ] {
        book.register_provider(provider(byte, &capabilities, rail), 10)
            .unwrap();
    }
    let mut registration = RegisterStream {
        operation_id: id(30),
        attestor_provider_id: id(ATTESTOR),
        state: stream_state(),
        source_evidence_digest: id(31),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut registration, &signer(100 + ATTESTOR));
    book.register_stream(registration, 40).unwrap();
    book.register_series(
        RegisterSeries {
            operation_id: id(33),
            series: ReceivableSeries {
                series_id: id(34),
                aethel_domain_id: id(39),
                stream_id: id(20),
                receivable_asset_id: id(35),
                issuer_participant_id: id(36),
                policy,
                valid_from: 1,
                maturity: 5_000,
                sequence: 0,
                status: ReceivableStatus::Active,
            },
        },
        40,
    )
    .unwrap();
    book
}

fn decision(book: &AethelBook) -> CreditDecision {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut decision = CreditDecision {
        operation_id: id(51),
        decision_id: id(52),
        request_id: id(50),
        provider_id: id(ASSESSOR),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        model_digest: id(53),
        policy_digest: id(54),
        decision_terms_commitment: id(55),
        proof_digest: None,
        valid_until: 4_000,
        nonce: id(57),
        signature: Vec::new(),
    };
    sign_artifact(&mut decision, &signer(100 + ASSESSOR));
    decision
}

fn hold(rail: &mut AttestedRail, hold: u8, coverage: u8, now: u64) -> GuaranteeBacking {
    let mut record = RecordHold {
        operation_id: id(hold + 1),
        operator_id: id(OPERATOR),
        hold: HoldRecord {
            facility_id: id(62),
            hold_id: id(hold),
            authority_id: id(43),
            asset_id: id(23),
            coverage_commitment: id(coverage),
            expires_at: 4_500,
            status: HoldStatus::Active,
            settlement_digest: None,
        },
        signature: Vec::new(),
    };
    sign::hold(&mut record, &signer(OPERATOR)).unwrap();
    rail.record_hold(record, now).unwrap();
    GuaranteeBacking {
        rail_id: rail.rail_id(),
        facility_id: id(62),
        hold_id: id(hold),
    }
}

fn guarantee(book: &AethelBook, backing: GuaranteeBacking, coverage: u8) -> GuaranteeCommitment {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut guarantee = GuaranteeCommitment {
        operation_id: id(60),
        guarantee_id: id(61),
        request_id: id(50),
        provider_id: id(GUARANTOR),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        credit_decision_id: Some(id(52)),
        backing,
        coverage_commitment: id(coverage),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(65),
        claim_policy_digest: id(38),
        proof_digest: None,
        valid_until: 4_000,
        nonce: id(67),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_artifact(&mut guarantee, &signer(100 + GUARANTOR));
    guarantee
}

fn reservation(rail: &mut AttestedRail, reservation: u8, amount: u8, now: u64) -> FundingBacking {
    let mut record = RecordReservation {
        operation_id: id(reservation + 1),
        operator_id: id(OPERATOR),
        reservation: ReservationRecord {
            reservation_id: id(reservation),
            asset_id: id(23),
            amount_commitment: id(amount),
            expires_at: 4_500,
            status: ReservationStatus::Active,
        },
        signature: Vec::new(),
    };
    sign::reservation(&mut record, &signer(OPERATOR)).unwrap();
    rail.record_reservation(record, now).unwrap();
    FundingBacking {
        rail_id: rail.rail_id(),
        asset_id: id(23),
        reservation_id: id(reservation),
    }
}

fn quote(book: &AethelBook, backing: FundingBacking, amount: u8) -> FundingQuote {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut quote = FundingQuote {
        operation_id: id(70),
        quote_id: id(71),
        request_id: id(50),
        provider_id: id(FUNDER),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        credit_decision_id: Some(id(52)),
        guarantee_id: Some(id(61)),
        backing,
        advance_commitment: id(amount),
        price_commitment: id(74),
        quote_terms_digest: id(75),
        policy_digest: id(76),
        proof_digest: None,
        valid_until: 4_000,
        nonce: id(78),
        signature: Vec::new(),
        bound_issuance_id: None,
    };
    sign_artifact(&mut quote, &signer(100 + FUNDER));
    quote
}

fn attest(
    rail: &AttestedRail,
    attestation_id: u8,
    action: SettledAction,
    at: u64,
) -> SettlementAttestation {
    let mut attestation = SettlementAttestation {
        attestation_id: id(attestation_id),
        operator_id: id(OPERATOR),
        rail_id: rail.rail_id(),
        instruction_digest: id(attestation_id.wrapping_add(1)),
        action,
        settled_at: at,
        signature: Vec::new(),
    };
    sign::settlement(&mut attestation, &signer(OPERATOR)).unwrap();
    attestation
}

fn issue_action(reservation_id: Option<[u8; 32]>) -> SettledAction {
    SettledAction::Issue {
        issuance_id: id(91),
        request_id: id(50),
        series_id: id(34),
        receivable_reference: id(92),
        face_value_commitment: id(94),
        owner_commitment: id(93),
        reservation_id,
    }
}

fn issuance(
    book: &AethelBook,
    attestation: &SettlementAttestation,
    guarantee_id: Option<[u8; 32]>,
    funding_quote_id: Option<[u8; 32]>,
) -> ReceivableIssuance {
    let stream = &book.stream(&id(20)).unwrap().state;
    ReceivableIssuance {
        operation_id: id(90),
        issuance_id: id(91),
        request_id: id(50),
        series_id: id(34),
        receivable_reference: id(92),
        owner_commitment: id(93),
        face_value_commitment: id(94),
        before_stream_state_version: stream.version,
        before_stream_state_root: stream.root().unwrap(),
        after_pledged_commitment: id(95),
        allocation_nullifier: id(96),
        credit_decision_id: Some(id(52)),
        guarantee_id,
        funding_quote_id,
        evidence: attestation.evidence().unwrap(),
        issued_at: 50,
    }
}

#[test]
fn a_receivable_is_backed_settled_and_claimed_through_operator_attestations() {
    let mut rail = rail_with_operator();
    let mut book = book(&rail, policy(true, true, false));
    book.record_credit_decision(decision(&book), 45).unwrap();

    // The guarantee must name a hold the operator recorded, for this
    // guarantor's authority, with exactly the committed coverage.
    let backing = hold(&mut rail, 63, 64, 45);
    assert!(matches!(
        book.record_guarantee(&rail, guarantee(&book, backing, 66), 46),
        Err(AethelError::Rail(_))
    ));
    book.record_guarantee(&rail, guarantee(&book, backing, 64), 46)
        .unwrap();

    // The quote must name a live reservation holding the advance.
    let funding = reservation(&mut rail, 72, 73, 46);
    assert!(matches!(
        book.record_funding_quote(&rail, quote(&book, funding, 79), 47),
        Err(AethelError::Rail(_))
    ));
    book.record_funding_quote(&rail, quote(&book, funding, 73), 47)
        .unwrap();

    // Issuance: the operator attests the settlement first; an attestation the
    // rail has not applied, or one for another reservation, is refused.
    let unapplied = attest(&rail, 110, issue_action(Some(id(72))), 50);
    let before = book.clone();
    assert!(matches!(
        book.issue_receivable(
            &rail,
            issuance(&book, &unapplied, Some(id(61)), Some(id(71))),
            &unapplied,
            50
        ),
        Err(AethelError::Rail(_))
    ));
    assert_eq!(book, before);
    let wrong_reservation = attest(&rail, 112, issue_action(None), 50);
    rail.apply_settlement(wrong_reservation.clone(), 50)
        .unwrap();
    assert_eq!(
        book.issue_receivable(
            &rail,
            issuance(&book, &wrong_reservation, Some(id(61)), Some(id(71))),
            &wrong_reservation,
            50
        ),
        Err(AethelError::Rail(RailError::Mismatch.to_string()))
    );
    let applied = unapplied.clone();
    rail.apply_settlement(applied.clone(), 50).unwrap();
    assert_eq!(
        rail.reservation(&id(72)).unwrap().status,
        ReservationStatus::Settled
    );
    // The same attestation cannot be applied twice.
    assert_eq!(
        rail.apply_settlement(applied.clone(), 50),
        Err(RailError::Replay)
    );
    book.issue_receivable(
        &rail,
        issuance(&book, &applied, Some(id(61)), Some(id(71))),
        &applied,
        50,
    )
    .unwrap();
    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Bound
    );
    book.validate().unwrap();
    rail.validate().unwrap();

    // Default, then a claim: the operator pays out the hold to the recovery
    // recipient; the book accepts the claim only against that settlement.
    let current = book.stream(&id(20)).unwrap().state.clone();
    let mut defaulted = current.clone();
    defaulted.version += 1;
    defaulted.as_of = 3_210;
    defaulted.status = StreamStatus::Defaulted;
    let mut transition = StreamTransition {
        operation_id: id(160),
        attestor_provider_id: id(ATTESTOR),
        before_state_root: current.root().unwrap(),
        after_state: defaulted.clone(),
        source_evidence_digest: id(161),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut transition, &signer(100 + ATTESTOR));
    book.transition_stream(transition, 3_210).unwrap();
    let mut attestation = DefaultAttestation {
        operation_id: id(170),
        attestation_id: id(171),
        provider_id: id(SERVICER),
        stream_id: id(20),
        stream_state_version: defaulted.version,
        stream_state_root: defaulted.root().unwrap(),
        event_digest: id(172),
        reason_digest: id(173),
        observed_at: 3_211,
        signature: Vec::new(),
    };
    sign_artifact(&mut attestation, &signer(100 + SERVICER));
    book.record_default(attestation, 3_211).unwrap();

    let payout = attest(
        &rail,
        180,
        SettledAction::Claim {
            claim_id: id(181),
            issuance_id: id(91),
            hold_id: id(63),
            amount_commitment: id(64),
            recipient_commitment: id(182),
        },
        3_300,
    );
    rail.apply_settlement(payout.clone(), 3_300).unwrap();
    assert_eq!(rail.hold(&id(63)).unwrap().status, HoldStatus::Consumed);
    let claim = GuaranteeClaim {
        operation_id: id(183),
        claim_id: id(181),
        guarantee_id: id(61),
        issuance_id: id(91),
        default_attestation_id: id(171),
        claim_amount_commitment: id(64),
        recovery_recipient_commitment: id(182),
        evidence: payout.evidence().unwrap(),
        claimed_at: 3_300,
    };
    let mut wrong_recipient = claim.clone();
    wrong_recipient.recovery_recipient_commitment = id(184);
    assert!(matches!(
        book.claim_guarantee(&rail, wrong_recipient, &payout, 3_300),
        Err(AethelError::Rail(_))
    ));
    book.claim_guarantee(&rail, claim, &payout, 3_300).unwrap();
    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Claimed
    );
    book.validate().unwrap();
    rail.validate().unwrap();

    // Both states round-trip through their persisted forms.
    let reloaded: AttestedRail =
        serde_json::from_str(&serde_json::to_string(&rail).unwrap()).unwrap();
    assert_eq!(reloaded, rail);
    let reloaded: AethelBook =
        serde_json::from_str(&serde_json::to_string(&book).unwrap()).unwrap();
    assert_eq!(reloaded, book);
}

#[test]
fn a_release_needs_the_operator_to_have_released_the_hold() {
    let mut rail = rail_with_operator();
    let mut book = book(&rail, policy(true, false, false));
    book.record_credit_decision(decision(&book), 45).unwrap();
    let backing = hold(&mut rail, 63, 64, 45);
    book.record_guarantee(&rail, guarantee(&book, backing, 64), 46)
        .unwrap();

    let released = attest(
        &rail,
        120,
        SettledAction::Release {
            guarantee_id: id(61),
            hold_id: id(63),
        },
        47,
    );
    let release = |at: u64, attestation: &SettlementAttestation| {
        let mut release = GuaranteeRelease {
            operation_id: id(121),
            guarantee_id: id(61),
            provider_id: id(GUARANTOR),
            evidence: attestation.evidence().unwrap(),
            released_at: at,
            signature: Vec::new(),
        };
        sign_artifact(&mut release, &signer(100 + GUARANTOR));
        release
    };
    // Not yet applied at the rail: the hold is still active.
    assert!(matches!(
        book.release_guarantee(&rail, release(47, &released), &released, 47),
        Err(AethelError::Rail(_))
    ));
    rail.apply_settlement(released.clone(), 47).unwrap();
    assert_eq!(rail.hold(&id(63)).unwrap().status, HoldStatus::Released);
    book.release_guarantee(&rail, release(47, &released), &released, 47)
        .unwrap();
    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Released
    );
    // A released hold cannot be claimed.
    let payout = attest(
        &rail,
        180,
        SettledAction::Claim {
            claim_id: id(181),
            issuance_id: id(91),
            hold_id: id(63),
            amount_commitment: id(64),
            recipient_commitment: id(182),
        },
        48,
    );
    assert_eq!(
        rail.apply_settlement(payout, 48),
        Err(RailError::HoldUnavailable)
    );
    book.validate().unwrap();
}

#[test]
fn a_revoked_operator_or_a_forged_attestation_moves_nothing() {
    let mut rail = rail_with_operator();
    let book = book(&rail, policy(false, false, false));
    let mut forged = attest(&rail, 110, issue_action(None), 50);
    forged.signature[3] ^= 1;
    assert_eq!(
        rail.apply_settlement(forged, 50),
        Err(RailError::InvalidSignature)
    );
    let mut impostor = attest(&rail, 111, issue_action(None), 50);
    impostor.operator_id = id(201);
    impostor.signature.clear();
    sign::settlement(&mut impostor, &signer(201)).unwrap();
    assert_eq!(
        rail.apply_settlement(impostor, 50),
        Err(RailError::UnknownOperator)
    );
    rail.revoke_operator(&id(OPERATOR)).unwrap();
    assert_eq!(
        rail.apply_settlement(attest(&rail, 112, issue_action(None), 50), 50),
        Err(RailError::UnknownOperator)
    );
    assert!(rail.settlement(&id(1)).is_none());
    book.validate().unwrap();
}

#[test]
fn an_issuer_signed_qualification_opens_an_anonymous_line() {
    let mut rail = rail_with_operator();
    let mut book = book(&rail, policy(true, false, true));
    let issuer_key = signer(140);
    let mut port = AttestedQualification::default();
    port.register(RegisterIssuerKey {
        operation_id: id(141),
        key: IssuerKey {
            issuer_provider_id: id(ISSUER),
            key_epoch: 1,
            public_key: issuer_key.verifying_key().to_bytes(),
            namespace_digest: id(142),
            subject_kinds: BTreeSet::from([SubjectKind::LegalEntity]),
            valid_from: 1,
            valid_until: 10_000,
        },
    })
    .unwrap();

    let decision = decision(&book);
    // A confidential series does not accept a bare provider artifact.
    assert_eq!(
        book.record_credit_decision(decision.clone(), 45),
        Err(AethelError::MissingConfidentialSubject)
    );
    let request = book
        .qualification_request(ConfidentialArtifact::CreditDecision(&decision), id(ISSUER))
        .unwrap();
    let mut attestation = QualificationAttestation {
        issuer_provider_id: id(ISSUER),
        key_epoch: 1,
        request_digest: aethel_rail_attested::request_digest(&request).unwrap(),
        subject_kind: SubjectKind::LegalEntity,
        subject_commitment: id(150),
        subject_nullifier: id(151),
        qualifications: vec![kyb()],
        valid_until: 9_000,
        signature: Vec::new(),
    };
    // Missing the required qualification.
    let mut unqualified = attestation.clone();
    unqualified.qualifications.clear();
    unqualified.sign(&issuer_key).unwrap();
    assert!(matches!(
        book.record_confidential_credit_decision(
            &port,
            id(ISSUER),
            &unqualified,
            decision.clone(),
            45
        ),
        Err(AethelError::Qualification(_))
    ));
    // Signed by a key the port does not know.
    attestation.sign(&signer(143)).unwrap();
    assert!(matches!(
        book.record_confidential_credit_decision(
            &port,
            id(ISSUER),
            &attestation,
            decision.clone(),
            45
        ),
        Err(AethelError::Qualification(_))
    ));
    // A provider without the credential-issuer capability is refused by the
    // book before the port sees anything.
    attestation.sign(&issuer_key).unwrap();
    assert_eq!(
        book.record_confidential_credit_decision(
            &port,
            id(ASSESSOR),
            &attestation,
            decision.clone(),
            45
        ),
        Err(AethelError::MissingProviderCapability)
    );
    book.record_confidential_credit_decision(&port, id(ISSUER), &attestation, decision.clone(), 45)
        .unwrap();
    let line = book.confidential_subject(&id(50)).unwrap().clone();
    assert_eq!(line.subject_nullifier, id(151));
    assert_eq!(line.proof_digest, attestation.statement().unwrap());
    // The same attestation cannot open the line twice, and the decision's
    // attestation does not serve the guarantee: it was made for another artifact.
    assert_eq!(
        book.record_confidential_credit_decision(
            &port,
            id(ISSUER),
            &attestation,
            decision.clone(),
            45
        ),
        Err(AethelError::Replay)
    );
    let backing = hold(&mut rail, 63, 64, 45);
    let guarantee = guarantee(&book, backing, 64);
    assert!(matches!(
        book.record_confidential_guarantee(
            &port,
            &rail,
            id(ISSUER),
            &attestation,
            guarantee.clone(),
            46
        ),
        Err(AethelError::Qualification(_))
    ));
    let guarantee_request = book
        .qualification_request(ConfidentialArtifact::Guarantee(&guarantee), id(ISSUER))
        .unwrap();
    let mut for_guarantee = attestation.clone();
    for_guarantee.request_digest =
        aethel_rail_attested::request_digest(&guarantee_request).unwrap();
    for_guarantee.sign(&issuer_key).unwrap();
    book.record_confidential_guarantee(&port, &rail, id(ISSUER), &for_guarantee, guarantee, 46)
        .unwrap();
    assert!(book
        .confidential_subject(&id(50))
        .unwrap()
        .same_subject_line(&line));
    assert_eq!(book.used_subject_nullifiers.len(), 1);
    assert_eq!(book.used_presentations.len(), 2);
    // A retired issuer key signs nothing new.
    port.retire(&id(ISSUER), 1, 46).unwrap();
    let mut late = for_guarantee.clone();
    late.request_digest = id(152);
    late.sign(&issuer_key).unwrap();
    assert!(matches!(
        port_verify_error(&port, &guarantee_request, &late, 47),
        aethel_rail_attested::QualificationError::IssuerNotAuthorized
    ));
    book.validate().unwrap();
    port.validate().unwrap();
    let reloaded: AttestedQualification =
        serde_json::from_str(&serde_json::to_string(&port).unwrap()).unwrap();
    assert_eq!(reloaded, port);
}

fn port_verify_error(
    port: &AttestedQualification,
    request: &aethel_core::QualificationRequest,
    presentation: &QualificationAttestation,
    now: u64,
) -> aethel_rail_attested::QualificationError {
    use aethel_core::QualificationPort;
    port.verify(request, presentation, now).unwrap_err()
}
