//! DeKYX as the book's qualification port: a confidential series links a
//! credit decision and a guarantee to one anonymous line through real
//! credentials and zero-knowledge presentations; revocation and issuer key
//! rotation govern what the line accepts next; one subject in two scopes
//! yields two unlinked lines. The settlement rail here is a test double that
//! knows one hold; the guarantee path needs nothing more from it.

use std::collections::BTreeSet;
use std::fmt;

use aethel_core::{
    AethelBook, AethelError, ClaimContext, ConfidentialArtifact, CreditDecision,
    FundingBackingContext, GuaranteeAuthority, GuaranteeBacking, GuaranteeBackingContext,
    GuaranteeCommitment, GuaranteeStatus, IssuanceContext, LossLayer, ProviderCapability,
    ProviderDefinition, ProviderStatus, Qualification, RailId, ReceivableSeries, ReceivableStatus,
    RegisterProvider, RegisterSeries, RegisterStream, ReleaseContext, SeriesPolicy, SettlementRail,
    StreamState, StreamStatus, SubjectKind,
};
use aethel_dekyx::{
    presentation_context, qualification_to_dekyx, DeKyxPortError, DeKyxQualification,
    PublishCredentialStatus, RegisterCredentialIssuer,
};
use aethel_provider_sdk::{test_support as provider_fixture, SignedArtifact};
use dekyx_core::{
    AnonymousPresentation, Credential, CredentialIssuer, CredentialRequest, CredentialWitness,
    DeKyxError, IssuerDefinition, IssuerStatus,
};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;

fn sign_artifact<A: SignedArtifact>(artifact: &mut A, key: &SigningKey, generation: u32) {
    let participant = [artifact.provider_id()[0] + 40; 32];
    aethel_provider_sdk::sign_artifact(
        artifact,
        &provider_fixture::signer(key),
        &provider_fixture::key_record(key, participant, generation),
    )
    .unwrap();
}

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&id(seed))
}

const RAIL: RailId = [0xa1; 32];

/// A rail that knows one hold and settles nothing. The guarantee path is the
/// only rail call this file makes.
struct OneHoldRail;

#[derive(Debug)]
struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("refused")
    }
}

impl SettlementRail for OneHoldRail {
    type Witness = ();
    type Error = Refused;

    fn rail_id(&self) -> RailId {
        RAIL
    }

    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), Refused> {
        (context.guarantee.backing.facility_id == id(62))
            .then_some(())
            .ok_or(Refused)
    }

    fn verify_funding_backing(&self, _: &FundingBackingContext<'_>) -> Result<(), Refused> {
        Err(Refused)
    }

    fn verify_issuance(&self, _: &IssuanceContext<'_>, _: &()) -> Result<(), Refused> {
        Err(Refused)
    }

    fn verify_release(&self, _: &ReleaseContext<'_>, _: &()) -> Result<(), Refused> {
        Err(Refused)
    }

    fn verify_claim(&self, _: &ClaimContext<'_>, _: &()) -> Result<(), Refused> {
        Err(Refused)
    }
}

fn provider(
    provider_id: u8,
    key: &SigningKey,
    capabilities: &[ProviderCapability],
    guarantor_id: Option<u8>,
) -> ProviderDefinition {
    ProviderDefinition {
        provider_id: id(provider_id),
        participant_id: id(provider_id + 40),
        capabilities: capabilities.iter().copied().collect::<BTreeSet<_>>(),
        public_key: key.verifying_key().to_bytes(),
        artifact_key: provider_fixture::key_record(key, id(provider_id + 40), 1),
        policy_registry_digest: id(provider_id + 80),
        guarantee_authority: guarantor_id.map(|authority| GuaranteeAuthority {
            rail_id: RAIL,
            authority_id: id(authority),
        }),
        valid_from: 1,
        valid_until: 2_000,
        sequence: 0,
        status: ProviderStatus::Active,
        retired_keys: Vec::new(),
    }
}

fn register_provider(book: &mut AethelBook, operation: u8, definition: ProviderDefinition) {
    book.register_provider(
        RegisterProvider {
            operation_id: id(operation),
            provider: definition,
        },
        10,
    )
    .unwrap();
}

fn kyb() -> Qualification {
    Qualification {
        namespace: "jp.kyb".into(),
        predicate_digest: id(130),
    }
}

fn confidential_policy() -> SeriesPolicy {
    SeriesPolicy {
        requires_credit_decision: true,
        requires_guarantee: true,
        requires_funding_reservation: false,
        requires_confidential_subject: true,
        subject_kind: SubjectKind::LegalEntity,
        required_qualifications: vec![kyb()],
        accepted_issuer_namespace_digest: None,
        accepted_stream_kind: None,
        allow_secondary_transfer: true,
        eligibility_policy_digest: id(37),
        claim_policy_digest: id(38),
    }
}

fn dekyx_definition(provider: u8, key: &SigningKey, epoch: u64) -> IssuerDefinition {
    IssuerDefinition {
        issuer_id: id(provider),
        key_epoch: epoch,
        public_key: key.verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::public_fixture_pq_key(&(key.verifying_key().to_bytes())),
        ),
        signature_suite: zkfmi_crypto::suite::Suite::new(
            zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65,
        ),
        supported_subjects: BTreeSet::from([dekyx_core::SubjectKind::LegalEntity]),
        namespace_digest: id(131),
        valid_from: 1,
        valid_until: 2_000,
        status: IssuerStatus::Active,
    }
}

fn credential_issuer(definition: &IssuerDefinition, key: &SigningKey) -> CredentialIssuer {
    CredentialIssuer::new(
        definition.clone(),
        key.clone(),
        zkfmi_crypto::test_support::public_fixture_pq_key(&key.verifying_key().to_bytes()),
    )
    .unwrap()
}

fn issuer_registration(
    operation: u8,
    provider: u8,
    provider_key: &SigningKey,
    definition: IssuerDefinition,
    previous_epochs_valid_until: Option<u64>,
) -> RegisterCredentialIssuer {
    let mut request = RegisterCredentialIssuer {
        operation_id: id(operation),
        provider_id: id(provider),
        issuer: definition,
        previous_epochs_valid_until,
        signature: Vec::new(),
    };
    sign_artifact(&mut request, provider_key, 1);
    request
}

fn status_publication(
    operation: u8,
    issuer: &CredentialIssuer,
    status_epoch: u64,
    revoked: Vec<[u8; 32]>,
) -> PublishCredentialStatus {
    PublishCredentialStatus {
        operation_id: id(operation),
        status_list: issuer
            .issue_status_list(status_epoch, 1, 1_900, revoked)
            .unwrap(),
    }
}

fn credential_for(
    issuer: &CredentialIssuer,
    definition: &IssuerDefinition,
    witness: &CredentialWitness,
    credential_id: u8,
    scope: u8,
) -> Credential {
    let request = CredentialRequest {
        credential_id: id(credential_id),
        issuer_id: definition.issuer_id,
        issuer_key_epoch: definition.key_epoch,
        subject_kind: dekyx_core::SubjectKind::LegalEntity,
        subject_commitment: witness.subject_commitment(),
        holder_public_key: witness.holder_public_key(),
        holder_suite: witness.holder_suite(),
        scope_digest: id(scope),
        policy_digest: id(37),
        qualifications: vec![qualification_to_dekyx(&kyb())],
        status_epoch: 1,
        valid_from: 1,
        valid_until: 900,
    };
    let proof = witness.prove_issuance(&request, &mut OsRng).unwrap();
    issuer.issue(request, proof).unwrap()
}

fn present(
    book: &AethelBook,
    credential: &Credential,
    witness: &CredentialWitness,
    artifact: ConfidentialArtifact<'_>,
) -> AnonymousPresentation {
    let request = book.qualification_request(artifact, id(4)).unwrap();
    AnonymousPresentation::create(
        credential.clone(),
        witness,
        presentation_context(&request),
        &[qualification_to_dekyx(&kyb())],
        &mut OsRng,
    )
    .unwrap()
}

fn signed_decision(
    book: &AethelBook,
    assessor: &SigningKey,
    operation: u8,
    decision_id: u8,
    request_id: u8,
    nonce: u8,
) -> CreditDecision {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut decision = CreditDecision {
        operation_id: id(operation),
        decision_id: id(decision_id),
        request_id: id(request_id),
        provider_id: id(2),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        model_digest: id(53),
        policy_digest: id(54),
        decision_terms_commitment: id(28),
        proof_digest: Some(id(56)),
        valid_until: 500,
        nonce: id(nonce),
        signature: Vec::new(),
    };
    sign_artifact(&mut decision, assessor, 1);
    decision
}

#[allow(clippy::too_many_arguments)]
fn signed_guarantee(
    book: &AethelBook,
    guarantor: &SigningKey,
    operation: u8,
    guarantee_id: u8,
    request_id: u8,
    decision_id: u8,
    hold: u8,
    nonce: u8,
) -> GuaranteeCommitment {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut guarantee = GuaranteeCommitment {
        operation_id: id(operation),
        guarantee_id: id(guarantee_id),
        request_id: id(request_id),
        provider_id: id(3),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        credit_decision_id: Some(id(decision_id)),
        backing: GuaranteeBacking {
            rail_id: RAIL,
            facility_id: id(62),
            hold_id: id(hold),
        },
        coverage_commitment: id(64),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(65),
        claim_policy_digest: id(38),
        proof_digest: None,
        valid_until: 500,
        nonce: id(nonce),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_artifact(&mut guarantee, guarantor, 1);
    guarantee
}

/// Attestor 1, assessor 2, guarantor 3, credential-issuer provider 4 (key
/// `signer(104)`), one stream, one confidential series, and a DeKYX port with
/// issuer key `signer(140)` at epoch 1 and no status list yet.
fn confidential_fixture() -> (
    AethelBook,
    DeKyxQualification,
    IssuerDefinition,
    CredentialIssuer,
) {
    let attestor = signer(101);
    let assessor = signer(102);
    let guarantor = signer(103);
    let issuer_provider = signer(104);
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(1, &attestor, &[ProviderCapability::StreamAttestor], None),
    );
    register_provider(
        &mut book,
        11,
        provider(2, &assessor, &[ProviderCapability::CreditAssessor], None),
    );
    register_provider(
        &mut book,
        12,
        provider(3, &guarantor, &[ProviderCapability::Guarantor], Some(43)),
    );
    register_provider(
        &mut book,
        13,
        provider(
            4,
            &issuer_provider,
            &[ProviderCapability::CredentialIssuer],
            None,
        ),
    );
    let mut registration = RegisterStream {
        operation_id: id(30),
        attestor_provider_id: id(1),
        state: StreamState {
            stream_id: id(20),
            kind_digest: id(29),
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
        },
        source_evidence_digest: id(31),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut registration, &attestor, 1);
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
                policy: confidential_policy(),
                valid_from: 1,
                maturity: 1_000,
                sequence: 0,
                status: ReceivableStatus::Active,
            },
        },
        40,
    )
    .unwrap();
    let dekyx_key = signer(140);
    let definition = dekyx_definition(4, &dekyx_key, 1);
    let issuer = credential_issuer(&definition, &dekyx_key);
    let mut port = DeKyxQualification::default();
    port.register_credential_issuer(
        &book,
        issuer_registration(140, 4, &issuer_provider, definition.clone(), None),
        41,
    )
    .unwrap();
    (book, port, definition, issuer)
}

#[test]
fn confidential_series_links_credit_and_guarantee_to_one_dekyx_line() {
    let (mut book, mut port, definition, issuer) = confidential_fixture();
    let rail = OneHoldRail;
    let assessor = signer(102);
    let guarantor = signer(103);
    let witness =
        CredentialWitness::random(vec![qualification_to_dekyx(&kyb())], &mut OsRng).unwrap();
    let credential = credential_for(&issuer, &definition, &witness, 150, 50);
    let decision = signed_decision(&book, &assessor, 51, 52, 50, 57);

    // A confidential series does not accept a bare provider artifact.
    assert_eq!(
        book.record_credit_decision(decision.clone(), 45),
        Err(AethelError::MissingConfidentialSubject)
    );
    // Until the issuer publishes a status list, DeKYX fails closed.
    let presentation = present(
        &book,
        &credential,
        &witness,
        ConfidentialArtifact::CreditDecision(&decision),
    );
    assert_eq!(
        book.record_confidential_credit_decision(&port, id(4), &presentation, decision.clone(), 45),
        Err(AethelError::Qualification(
            DeKyxError::MissingStatusList.to_string()
        ))
    );
    port.publish_credential_status(status_publication(141, &issuer, 1, vec![]), 42)
        .unwrap();

    // A credential issued by the assessor itself names a provider without the
    // credential-issuer capability and is refused before any DeKYX check.
    let assessor_dekyx = signer(141);
    let assessor_definition = dekyx_definition(2, &assessor_dekyx, 1);
    let assessor_issuer = credential_issuer(&assessor_definition, &assessor_dekyx);
    let self_issued = credential_for(&assessor_issuer, &assessor_definition, &witness, 151, 50);
    let self_presentation = present(
        &book,
        &self_issued,
        &witness,
        ConfidentialArtifact::CreditDecision(&decision),
    );
    assert_eq!(
        book.record_confidential_credit_decision(
            &port,
            id(2),
            &self_presentation,
            decision.clone(),
            45
        ),
        Err(AethelError::MissingProviderCapability)
    );
    // Claiming the issuer provider for a credential another issuer signed is
    // refused by DeKYX.
    assert!(matches!(
        book.record_confidential_credit_decision(
            &port,
            id(4),
            &self_presentation,
            decision.clone(),
            45
        ),
        Err(AethelError::Qualification(_))
    ));

    let before = book.clone();
    book.record_confidential_credit_decision(&port, id(4), &presentation, decision.clone(), 45)
        .unwrap();
    let binding = book.confidential_subject(&id(50)).unwrap().clone();
    assert_eq!(binding.issuer_provider_id, id(4));
    assert_eq!(binding.issuer_key_epoch, 1);
    assert_eq!(binding.subject_commitment, witness.subject_commitment());
    assert_eq!(binding.subject_nullifier, presentation.nullifier);
    assert_eq!(binding.policy_digest, id(37));
    assert_eq!(binding.proof_digest, presentation.digest().unwrap());
    assert_eq!(binding.subject_kind, SubjectKind::LegalEntity);

    // The guarantee needs its own presentation: the decision's transcript is
    // bound to the decision and a tampered transcript fails the proof.
    let guarantee = signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 63, 67);
    assert_eq!(
        book.record_confidential_guarantee(
            &port,
            &rail,
            id(4),
            &presentation,
            guarantee.clone(),
            46
        ),
        Err(AethelError::Qualification(
            DeKyxError::RequirementMismatch.to_string()
        ))
    );
    let guarantee_presentation = present(
        &book,
        &credential,
        &witness,
        ConfidentialArtifact::Guarantee(&guarantee),
    );
    let mut tampered = guarantee_presentation.clone();
    tampered.response_subject[0] ^= 1;
    assert!(matches!(
        book.record_confidential_guarantee(&port, &rail, id(4), &tampered, guarantee.clone(), 46),
        Err(AethelError::Qualification(_))
    ));
    book.record_confidential_guarantee(&port, &rail, id(4), &guarantee_presentation, guarantee, 46)
        .unwrap();
    assert_eq!(guarantee_presentation.nullifier, presentation.nullifier);
    assert_ne!(
        guarantee_presentation.digest().unwrap(),
        presentation.digest().unwrap()
    );
    // The line keeps the first binding; both presentations are consumed.
    assert_eq!(
        book.confidential_subject(&id(50)).unwrap().proof_digest,
        presentation.digest().unwrap()
    );
    assert_eq!(book.used_presentations.len(), 2);
    assert_eq!(book.used_subject_nullifiers.len(), 1);
    book.validate().unwrap();
    assert_ne!(before.root().unwrap(), book.root().unwrap());

    // Book and DeKYX state each round-trip through their persisted forms.
    let reloaded: AethelBook =
        serde_json::from_str(&serde_json::to_string(&book).unwrap()).unwrap();
    assert_eq!(reloaded, book);
    reloaded.validate().unwrap();
    let reloaded: DeKyxQualification =
        serde_json::from_str(&serde_json::to_string(&port).unwrap()).unwrap();
    assert_eq!(reloaded, port);
}

#[test]
fn revocation_and_key_rotation_govern_new_artifacts_on_a_line() {
    let (mut book, mut port, definition, issuer) = confidential_fixture();
    let rail = OneHoldRail;
    let assessor = signer(102);
    let guarantor = signer(103);
    let issuer_provider = signer(104);
    port.publish_credential_status(status_publication(141, &issuer, 1, vec![]), 42)
        .unwrap();
    let witness =
        CredentialWitness::random(vec![qualification_to_dekyx(&kyb())], &mut OsRng).unwrap();
    let credential = credential_for(&issuer, &definition, &witness, 150, 50);
    let decision = signed_decision(&book, &assessor, 51, 52, 50, 57);
    let presentation = present(
        &book,
        &credential,
        &witness,
        ConfidentialArtifact::CreditDecision(&decision),
    );
    book.record_confidential_credit_decision(&port, id(4), &presentation, decision, 45)
        .unwrap();
    let line = book.confidential_subject(&id(50)).unwrap().clone();

    // Revocation: a newer status list naming the credential stops new artifacts.
    port.publish_credential_status(
        status_publication(142, &issuer, 2, vec![credential.digest().unwrap()]),
        46,
    )
    .unwrap();
    let guarantee = signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 63, 67);
    let revoked_presentation = present(
        &book,
        &credential,
        &witness,
        ConfidentialArtifact::Guarantee(&guarantee),
    );
    assert_eq!(
        book.record_confidential_guarantee(
            &port,
            &rail,
            id(4),
            &revoked_presentation,
            guarantee.clone(),
            46
        ),
        Err(AethelError::Qualification(
            DeKyxError::RevokedCredential.to_string()
        ))
    );
    // An older or equal status epoch cannot lift the revocation, and a list
    // signed by a key that is not the registered issuer key is refused.
    assert_eq!(
        port.publish_credential_status(status_publication(143, &issuer, 2, vec![]), 46),
        Err(DeKyxPortError::DeKyx(DeKyxError::StaleStatusList))
    );
    let impostor = credential_issuer(&dekyx_definition(4, &signer(143), 1), &signer(143));
    assert_eq!(
        port.publish_credential_status(status_publication(144, &impostor, 3, vec![]), 46),
        Err(DeKyxPortError::DeKyx(
            DeKyxError::InvalidStatusListSignature
        ))
    );

    // Key rotation must come from the vouching provider and must say what
    // happens to the earlier epoch.
    let rotated_key = signer(145);
    let rotated = dekyx_definition(4, &rotated_key, 2);
    assert_eq!(
        port.register_credential_issuer(
            &book,
            issuer_registration(146, 4, &signer(102), rotated.clone(), Some(0)),
            47,
        ),
        Err(DeKyxPortError::Provider(
            aethel_provider_sdk::ProviderError::InvalidSignature
        ))
    );
    assert_eq!(
        port.register_credential_issuer(
            &book,
            issuer_registration(146, 4, &issuer_provider, rotated.clone(), None),
            47,
        ),
        Err(DeKyxPortError::InvalidCredentialIssuer)
    );
    port.register_credential_issuer(
        &book,
        issuer_registration(146, 4, &issuer_provider, rotated.clone(), Some(0)),
        47,
    )
    .unwrap();
    assert_eq!(
        port.directory.issuer(&id(4), 1).unwrap().status,
        IssuerStatus::Revoked
    );
    let rotated_issuer = credential_issuer(&rotated, &rotated_key);
    port.publish_credential_status(status_publication(147, &rotated_issuer, 1, vec![]), 47)
        .unwrap();

    // The re-issued credential under the new key continues the same line.
    let reissued = credential_for(&rotated_issuer, &rotated, &witness, 152, 50);
    let reissued_presentation = present(
        &book,
        &reissued,
        &witness,
        ConfidentialArtifact::Guarantee(&guarantee),
    );
    book.record_confidential_guarantee(&port, &rail, id(4), &reissued_presentation, guarantee, 48)
        .unwrap();
    let stored = book.confidential_subject(&id(50)).unwrap();
    assert!(stored.same_subject_line(&line));
    assert_eq!(stored.issuer_key_epoch, 1);
    assert_eq!(reissued_presentation.nullifier, line.subject_nullifier);
    // A presentation under the retired epoch is no longer accepted at all.
    let second_decision = signed_decision(&book, &assessor, 70, 71, 50, 72);
    let retired_presentation = present(
        &book,
        &credential,
        &witness,
        ConfidentialArtifact::CreditDecision(&second_decision),
    );
    assert_eq!(
        book.record_confidential_credit_decision(
            &port,
            id(4),
            &retired_presentation,
            second_decision,
            48
        ),
        Err(AethelError::Qualification(
            DeKyxError::IssuerNotAuthorized.to_string()
        ))
    );
    book.validate().unwrap();
}

#[test]
fn one_subject_in_two_request_scopes_yields_unlinked_lines() {
    let (mut book, mut port, definition, issuer) = confidential_fixture();
    let assessor = signer(102);
    port.publish_credential_status(status_publication(141, &issuer, 1, vec![]), 42)
        .unwrap();
    let witness =
        CredentialWitness::random(vec![qualification_to_dekyx(&kyb())], &mut OsRng).unwrap();
    let other_scope_witness = witness.rerandomize(&mut OsRng);
    let first = credential_for(&issuer, &definition, &witness, 150, 50);
    let second = credential_for(&issuer, &definition, &other_scope_witness, 151, 122);

    let first_decision = signed_decision(&book, &assessor, 51, 52, 50, 57);
    let first_presentation = present(
        &book,
        &first,
        &witness,
        ConfidentialArtifact::CreditDecision(&first_decision),
    );
    book.record_confidential_credit_decision(&port, id(4), &first_presentation, first_decision, 45)
        .unwrap();
    let second_decision = signed_decision(&book, &assessor, 120, 121, 122, 123);
    // The first credential cannot be presented for the second line at all.
    let second_request = book
        .qualification_request(
            ConfidentialArtifact::CreditDecision(&second_decision),
            id(4),
        )
        .unwrap();
    assert_eq!(
        AnonymousPresentation::create(
            first.clone(),
            &witness,
            presentation_context(&second_request),
            &[qualification_to_dekyx(&kyb())],
            &mut OsRng,
        )
        .map(|_| ()),
        Err(DeKyxError::MismatchedWitnessOrContext)
    );
    let second_presentation = present(
        &book,
        &second,
        &other_scope_witness,
        ConfidentialArtifact::CreditDecision(&second_decision),
    );
    book.record_confidential_credit_decision(
        &port,
        id(4),
        &second_presentation,
        second_decision,
        46,
    )
    .unwrap();

    let line_a = book.confidential_subject(&id(50)).unwrap();
    let line_b = book.confidential_subject(&id(122)).unwrap();
    assert_ne!(line_a.subject_commitment, line_b.subject_commitment);
    assert_ne!(line_a.subject_nullifier, line_b.subject_nullifier);
    assert_ne!(line_a.subject_line_id, line_b.subject_line_id);
    assert!(!line_a.same_subject_line(line_b));
    assert_eq!(book.used_subject_nullifiers.len(), 2);
    book.validate().unwrap();
}
