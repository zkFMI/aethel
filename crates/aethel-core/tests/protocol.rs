//! The book against a rail that keeps its own ledger of backings and
//! settlements. Nothing here is zkFMI: the rail is a test double whose only
//! job is to answer the port truthfully about what it was told exists, and to
//! record what the book asked it to verify. The DeKYX qualification path is
//! exercised in `aethel-dekyx`; the attested rail in `aethel-rail-attested`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt;

use aethel_core::{
    AethelBook, AethelError, ClaimContext, CreditDecision, FundingBacking, FundingBackingContext,
    FundingQuote, GuaranteeAuthority, GuaranteeBacking, GuaranteeBackingContext, GuaranteeClaim,
    GuaranteeCommitment, GuaranteeRelease, GuaranteeStatus, IssuanceContext, LossLayer,
    ProviderCapability, ProviderDefinition, ProviderStatus, RailId, ReceivableIssuance,
    ReceivableSeries, ReceivableStatus, RegisterProvider, RegisterSeries, RegisterStream,
    ReleaseContext, RotateProviderKey, SeriesPolicy, SetProviderStatus, SettlementEvidence,
    SettlementRail, StreamState, StreamStatus, SubjectKind,
};
use aethel_provider_sdk::{test_support as provider_fixture, SignedArtifact};
use ed25519_dalek::SigningKey;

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
const OTHER_RAIL: RailId = [0xa2; 32];
const STREAM_KIND: [u8; 32] = [0x1d; 32];

/// What the test rail holds: which facility/hold and reservation records are
/// live, and which settlements it has finalized. `refuse` makes it say no to
/// everything, so a refusal's effect on the book can be observed.
#[derive(Default)]
struct TestRail {
    holds: RefCell<BTreeSet<GuaranteeBacking>>,
    reservations: RefCell<BTreeSet<FundingBacking>>,
    settled: RefCell<BTreeSet<[u8; 32]>>,
    refuse: Cell<bool>,
    verified: RefCell<Vec<&'static str>>,
}

#[derive(Debug)]
struct Refused(&'static str);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// The witness a test settlement carries: the settlement digest the rail
/// finalized for exactly this action.
struct Witness([u8; 32]);

impl TestRail {
    fn with_hold(&self, backing: GuaranteeBacking) -> &Self {
        self.holds.borrow_mut().insert(backing);
        self
    }

    fn with_reservation(&self, backing: FundingBacking) -> &Self {
        self.reservations.borrow_mut().insert(backing);
        self
    }

    fn settle(&self, digest: [u8; 32]) -> Witness {
        self.settled.borrow_mut().insert(digest);
        Witness(digest)
    }

    fn check(&self, what: &'static str, ok: bool) -> Result<(), Refused> {
        self.verified.borrow_mut().push(what);
        if self.refuse.get() {
            return Err(Refused("rail refuses everything"));
        }
        if ok {
            Ok(())
        } else {
            Err(Refused(what))
        }
    }
}

impl SettlementRail for TestRail {
    type Witness = Witness;
    type Error = Refused;

    fn rail_id(&self) -> RailId {
        RAIL
    }

    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), Refused> {
        let ok = self.holds.borrow().contains(&context.guarantee.backing)
            && context
                .provider
                .guarantee_authority
                .is_some_and(|authority| authority.rail_id == RAIL);
        self.check("guarantee backing", ok)
    }

    fn verify_funding_backing(&self, context: &FundingBackingContext<'_>) -> Result<(), Refused> {
        let ok = self.reservations.borrow().contains(&context.quote.backing);
        self.check("funding backing", ok)
    }

    fn verify_issuance(
        &self,
        context: &IssuanceContext<'_>,
        witness: &Witness,
    ) -> Result<(), Refused> {
        let ok = self.settled.borrow().contains(&witness.0)
            && context.issuance.evidence.settlement_digest == witness.0
            && context.after_stream.version == context.stream.version + 1
            && context.before_book_root != [0; 32];
        self.check("issuance", ok)
    }

    fn verify_release(
        &self,
        context: &ReleaseContext<'_>,
        witness: &Witness,
    ) -> Result<(), Refused> {
        let ok = self.settled.borrow().contains(&witness.0)
            && context.release.evidence.settlement_digest == witness.0;
        self.check("release", ok)
    }

    fn verify_claim(&self, context: &ClaimContext<'_>, witness: &Witness) -> Result<(), Refused> {
        let ok = self.settled.borrow().contains(&witness.0)
            && context.claim.evidence.settlement_digest == witness.0
            && context.guarantee.bound_issuance_id == Some(context.issuance.issuance_id);
        self.check("claim", ok)
    }
}

fn evidence(settlement: u8) -> SettlementEvidence {
    SettlementEvidence {
        rail_id: RAIL,
        instruction_digest: id(settlement.wrapping_add(100)),
        settlement_digest: id(settlement),
        proof_digest: None,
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

fn initial_stream() -> StreamState {
    StreamState {
        stream_id: id(20),
        kind_digest: STREAM_KIND,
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

fn register_stream(book: &mut AethelBook, attestor: &SigningKey) {
    let mut request = RegisterStream {
        operation_id: id(30),
        attestor_provider_id: id(1),
        state: initial_stream(),
        source_evidence_digest: id(31),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut request, attestor, 1);
    book.register_stream(request, 40).unwrap();
}

fn series(policy: SeriesPolicy) -> RegisterSeries {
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
            maturity: 1_000,
            sequence: 0,
            status: ReceivableStatus::Active,
        },
    }
}

fn register_series(book: &mut AethelBook, policy: SeriesPolicy) {
    book.register_series(series(policy), 40).unwrap();
}

fn policy(credit: bool, guarantee: bool, funding: bool) -> SeriesPolicy {
    SeriesPolicy {
        requires_credit_decision: credit,
        requires_guarantee: guarantee,
        requires_funding_reservation: funding,
        requires_confidential_subject: false,
        subject_kind: SubjectKind::LegalEntity,
        required_qualifications: Vec::new(),
        accepted_issuer_namespace_digest: None,
        accepted_stream_kind: None,
        allow_secondary_transfer: true,
        eligibility_policy_digest: id(37),
        claim_policy_digest: id(38),
    }
}

fn issuance(
    book: &AethelBook,
    credit_decision_id: Option<[u8; 32]>,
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
        credit_decision_id,
        guarantee_id,
        funding_quote_id,
        evidence: evidence(98),
        issued_at: 50,
    }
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
    let provider = book.provider(&decision.provider_id).unwrap();
    let generation = provider
        .retired_keys
        .iter()
        .map(|key| &key.artifact_key)
        .chain(std::iter::once(&provider.artifact_key))
        .find(|key| {
            key.public_key(&assessor.verifying_key().to_bytes())[..32]
                == assessor.verifying_key().to_bytes()
        })
        .map_or(1, |key| key.key_version());
    sign_artifact(&mut decision, assessor, generation);
    decision
}

fn backing(hold: u8) -> GuaranteeBacking {
    GuaranteeBacking {
        rail_id: RAIL,
        facility_id: id(62),
        hold_id: id(hold),
    }
}

// Six small identifiers name one guarantee fixture; a struct would only
// restate the field names at every call site.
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
        backing: backing(hold),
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

fn funding_backing(reservation: u8) -> FundingBacking {
    FundingBacking {
        rail_id: RAIL,
        asset_id: id(23),
        reservation_id: id(reservation),
    }
}

fn signed_quote(book: &AethelBook, funder: &SigningKey, reservation: u8) -> FundingQuote {
    let stream = &book.stream(&id(20)).unwrap().state;
    let mut quote = FundingQuote {
        operation_id: id(70),
        quote_id: id(71),
        request_id: id(50),
        provider_id: id(4),
        series_id: id(34),
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        credit_decision_id: Some(id(52)),
        guarantee_id: Some(id(61)),
        backing: funding_backing(reservation),
        advance_commitment: id(73),
        price_commitment: id(74),
        quote_terms_digest: id(75),
        policy_digest: id(76),
        proof_digest: None,
        valid_until: 500,
        nonce: id(78),
        signature: Vec::new(),
        bound_issuance_id: None,
    };
    sign_artifact(&mut quote, funder, 1);
    quote
}

#[test]
fn unguaranteed_receivable_is_valid_when_series_policy_allows_it() {
    let attestor = signer(101);
    let rail = TestRail::default();
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(1, &attestor, &[ProviderCapability::StreamAttestor], None),
    );
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(false, false, false));

    let request = issuance(&book, None, None, None);
    let witness = rail.settle(id(98));
    let before = book.clone();
    let mut future = request.clone();
    future.issued_at = 52;
    assert_eq!(
        book.issue_receivable(&rail, future, &witness, 51),
        Err(AethelError::InvalidIssuance)
    );
    assert_eq!(book, before);
    book.issue_receivable(&rail, request, &witness, 51).unwrap();

    assert_eq!(book.stream(&id(20)).unwrap().state.version, 2);
    assert_eq!(*rail.verified.borrow(), vec!["issuance"]);
    assert!(book.validate().is_ok());
}

#[test]
fn the_book_does_not_move_when_the_rail_refuses() {
    let attestor = signer(101);
    let rail = TestRail::default();
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(1, &attestor, &[ProviderCapability::StreamAttestor], None),
    );
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(false, false, false));
    let before = book.clone();

    // A witness the rail never finalized.
    assert!(matches!(
        book.issue_receivable(
            &rail,
            issuance(&book, None, None, None),
            &Witness(id(98)),
            50
        ),
        Err(AethelError::Rail(_))
    ));
    assert_eq!(book, before);

    // Evidence naming another rail never reaches the port.
    let mut foreign = issuance(&book, None, None, None);
    foreign.evidence.rail_id = OTHER_RAIL;
    let witness = rail.settle(id(98));
    assert_eq!(
        book.issue_receivable(&rail, foreign, &witness, 50),
        Err(AethelError::InvalidIssuance)
    );
    assert_eq!(book, before);
    assert_eq!(*rail.verified.borrow(), vec!["issuance"]);

    // A rail that refuses outright leaves the book untouched too.
    rail.refuse.set(true);
    assert!(matches!(
        book.issue_receivable(&rail, issuance(&book, None, None, None), &witness, 50),
        Err(AethelError::Rail(_))
    ));
    assert_eq!(book, before);
}

#[test]
fn a_series_may_restrict_the_stream_kinds_it_finances() {
    let attestor = signer(101);
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(1, &attestor, &[ProviderCapability::StreamAttestor], None),
    );
    register_stream(&mut book, &attestor);
    let mut lease_only = policy(false, false, false);
    lease_only.accepted_stream_kind = Some([0x2e; 32]);
    assert_eq!(
        book.register_series(series(lease_only), 40),
        Err(AethelError::InvalidSeries)
    );
    let mut this_kind = policy(false, false, false);
    this_kind.accepted_stream_kind = Some(STREAM_KIND);
    book.register_series(series(this_kind), 40).unwrap();
    book.validate().unwrap();
}

#[test]
fn assessor_guarantor_and_liquidity_provider_are_independent_capabilities() {
    let attestor = signer(101);
    let assessor = signer(102);
    let guarantor = signer(103);
    let funder = signer(104);
    let rail = TestRail::default();
    rail.with_hold(backing(63))
        .with_reservation(funding_backing(72));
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
        provider(4, &funder, &[ProviderCapability::LiquidityProvider], None),
    );
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, true, true));

    book.record_credit_decision(signed_decision(&book, &assessor, 51, 52, 50, 57), 45)
        .unwrap();

    // A guarantee whose hold the rail does not know is refused before it is
    // recorded; the one the rail holds is accepted.
    let unknown_hold = signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 99, 67);
    assert!(matches!(
        book.record_guarantee(&rail, unknown_hold, 46),
        Err(AethelError::Rail(_))
    ));
    assert!(book.guarantees.is_empty());
    book.record_guarantee(
        &rail,
        signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 63, 67),
        46,
    )
    .unwrap();
    // The same backing cannot back two guarantees.
    assert_eq!(
        book.record_guarantee(
            &rail,
            signed_guarantee(&book, &guarantor, 68, 69, 50, 52, 63, 66),
            46
        ),
        Err(AethelError::InvalidGuarantee)
    );

    book.record_funding_quote(&rail, signed_quote(&book, &funder, 72), 47)
        .unwrap();

    let witness = rail.settle(id(98));
    book.issue_receivable(
        &rail,
        issuance(&book, Some(id(52)), Some(id(61)), Some(id(71))),
        &witness,
        50,
    )
    .unwrap();

    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Bound
    );
    assert_eq!(
        book.funding_quotes
            .get(&hex::encode(id(71)))
            .unwrap()
            .bound_issuance_id,
        Some(id(91))
    );
    assert_eq!(
        *rail.verified.borrow(),
        vec![
            "guarantee backing",
            "guarantee backing",
            "funding backing",
            "issuance"
        ]
    );
    assert!(book.validate().is_ok());

    let mut mismatched_snapshot = book.clone();
    mismatched_snapshot
        .issuances
        .get_mut(&hex::encode(id(91)))
        .unwrap()
        .request_id = id(99);
    assert_eq!(
        mismatched_snapshot.validate(),
        Err(AethelError::InvalidState)
    );
}

#[test]
fn credit_decision_cannot_substitute_for_required_guarantee() {
    let attestor = signer(101);
    let assessor = signer(102);
    let rail = TestRail::default();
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
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, true, false));
    book.record_credit_decision(signed_decision(&book, &assessor, 51, 52, 50, 57), 45)
        .unwrap();

    let witness = rail.settle(id(98));
    assert_eq!(
        book.issue_receivable(
            &rail,
            issuance(&book, Some(id(52)), None, None),
            &witness,
            50
        ),
        Err(AethelError::MissingRequiredArtifact)
    );
    assert!(rail.verified.borrow().is_empty());
}

#[test]
fn guarantor_capability_requires_a_guarantee_authority_at_a_rail() {
    let key = signer(103);
    assert_eq!(
        provider(3, &key, &[ProviderCapability::Guarantor], None)
            .validate_initial()
            .map_err(AethelError::from),
        Err(AethelError::MissingGuaranteeAuthority)
    );
    // An authority at another rail cannot back a guarantee on this one.
    let attestor = signer(101);
    let assessor = signer(102);
    let rail = TestRail::default();
    rail.with_hold(backing(63));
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
    let mut elsewhere = provider(3, &key, &[ProviderCapability::Guarantor], Some(43));
    elsewhere.guarantee_authority = Some(GuaranteeAuthority {
        rail_id: OTHER_RAIL,
        authority_id: id(43),
    });
    register_provider(&mut book, 12, elsewhere);
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, true, false));
    book.record_credit_decision(signed_decision(&book, &assessor, 51, 52, 50, 57), 45)
        .unwrap();
    assert_eq!(
        book.record_guarantee(
            &rail,
            signed_guarantee(&book, &key, 60, 61, 50, 52, 63, 67),
            46
        ),
        Err(AethelError::InvalidGuarantee)
    );
}

#[test]
fn one_operator_can_bundle_credit_guarantee_and_liquidity_capabilities() {
    let aethel_operator = signer(105);
    let bundled = provider(
        5,
        &aethel_operator,
        &[
            ProviderCapability::CreditAssessor,
            ProviderCapability::Guarantor,
            ProviderCapability::LiquidityProvider,
        ],
        Some(45),
    );
    bundled.validate_initial().unwrap();

    let mut book = AethelBook::default();
    register_provider(&mut book, 15, bundled);
    let registered = book.provider(&id(5)).unwrap();
    assert!(registered.has(ProviderCapability::CreditAssessor, 50));
    assert!(registered.has(ProviderCapability::Guarantor, 50));
    assert!(registered.has(ProviderCapability::LiquidityProvider, 50));
}

fn provider_rotation(
    provider: u8,
    next: &SigningKey,
    signer_of_request: &SigningKey,
    operation: u8,
    expected_sequence: u64,
    rotated_at: u64,
) -> RotateProviderKey {
    let mut rotation = RotateProviderKey {
        operation_id: id(operation),
        provider_id: id(provider),
        next_public_key: next.verifying_key().to_bytes(),
        next_artifact_key: provider_fixture::key_record(
            next,
            id(provider + 40),
            expected_sequence as u32 + 2,
        ),
        expected_sequence,
        rotated_at,
        signature: Vec::new(),
    };
    if signer_of_request.verifying_key() == next.verifying_key() {
        rotation
            .sign_possession(&provider_fixture::signer(next))
            .unwrap();
    } else {
        rotation.signature = aethel_provider_sdk::sign_provider_statement(
            &provider_fixture::signer(signer_of_request),
            &provider_fixture::key_record(
                signer_of_request,
                id(provider + 40),
                expected_sequence as u32 + 2,
            ),
            &rotation.provider_id,
            &rotation.statement().unwrap(),
        )
        .unwrap();
    }
    rotation
}

fn provider_status(
    provider: u8,
    status: ProviderStatus,
    operation: u8,
    expected_sequence: u64,
    effective_at: u64,
) -> SetProviderStatus {
    SetProviderStatus {
        operation_id: id(operation),
        provider_id: id(provider),
        status,
        expected_sequence,
        effective_at,
    }
}

#[test]
fn provider_key_rotation_retires_the_old_key_but_keeps_what_it_recorded() {
    let attestor = signer(101);
    let assessor = signer(102);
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
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, false, false));
    let first = signed_decision(&book, &assessor, 51, 52, 50, 57);
    book.record_credit_decision(first.clone(), 45).unwrap();

    // Possession of the next key is what the request proves; the old key
    // cannot sign a rotation, and the sequence names the exact prior state.
    let next = signer(112);
    assert_eq!(
        book.rotate_provider_key(provider_rotation(2, &next, &assessor, 70, 0, 46), 46),
        Err(AethelError::InvalidSignature)
    );
    assert_eq!(
        book.rotate_provider_key(provider_rotation(2, &next, &next, 70, 1, 46), 46),
        Err(AethelError::StaleSequence)
    );
    let before = book.clone();
    assert_eq!(
        book.rotate_provider_key(provider_rotation(2, &next, &next, 70, 0, 47), 46),
        Err(AethelError::OutsideValidityWindow)
    );
    assert_eq!(book, before);
    book.rotate_provider_key(provider_rotation(2, &next, &next, 70, 0, 46), 47)
        .unwrap();
    let rotated = book.provider(&id(2)).unwrap().clone();
    assert_eq!(rotated.sequence, 1);
    assert_eq!(rotated.public_key, next.verifying_key().to_bytes());
    assert_eq!(rotated.retired_keys.len(), 1);
    assert_eq!(rotated.retired_keys[0].retired_at, 47);
    assert_eq!(
        rotated.registration_key(),
        assessor.verifying_key().to_bytes()
    );

    // The retired key signs nothing new; the next key does; the decision the
    // retired key signed while it was live is still part of a valid book.
    assert_eq!(
        book.record_credit_decision(signed_decision(&book, &assessor, 71, 72, 50, 73), 47),
        Err(AethelError::InvalidSignature)
    );
    book.record_credit_decision(signed_decision(&book, &next, 71, 72, 50, 73), 47)
        .unwrap();
    book.validate().unwrap();
    assert_eq!(book.credit_decisions.len(), 2);
    // A key that was ever the provider's cannot come back.
    assert_eq!(
        book.rotate_provider_key(provider_rotation(2, &assessor, &assessor, 74, 1, 48), 48),
        Err(AethelError::InvalidProviderKey)
    );

    // Suspension stops new artifacts, reinstatement resumes them, revocation
    // is terminal and blocks rotation too. Nothing recorded is removed.
    book.set_provider_status(provider_status(2, ProviderStatus::Suspended, 75, 1, 49), 49)
        .unwrap();
    let while_suspended = signed_decision(&book, &next, 76, 77, 50, 78);
    assert_eq!(
        book.record_credit_decision(while_suspended.clone(), 49),
        Err(AethelError::MissingProviderCapability)
    );
    assert_eq!(
        book.set_provider_status(provider_status(2, ProviderStatus::Active, 79, 1, 50), 50),
        Err(AethelError::StaleSequence)
    );
    book.set_provider_status(provider_status(2, ProviderStatus::Active, 79, 2, 50), 50)
        .unwrap();
    book.record_credit_decision(while_suspended, 50).unwrap();
    book.set_provider_status(provider_status(2, ProviderStatus::Revoked, 80, 3, 51), 51)
        .unwrap();
    assert_eq!(
        book.set_provider_status(provider_status(2, ProviderStatus::Active, 81, 4, 52), 52),
        Err(AethelError::ProviderRevoked)
    );
    assert_eq!(
        book.rotate_provider_key(
            provider_rotation(2, &signer(113), &signer(113), 82, 4, 52),
            52
        ),
        Err(AethelError::ProviderRevoked)
    );
    assert_eq!(book.provider(&id(2)).unwrap().sequence, 4);
    assert_eq!(book.credit_decisions.len(), 3);
    book.validate().unwrap();
    let reloaded: AethelBook =
        serde_json::from_str(&serde_json::to_string(&book).unwrap()).unwrap();
    assert_eq!(reloaded, book);
    reloaded.validate().unwrap();
}

#[test]
fn provider_status_uses_signed_lower_bound_and_consensus_sequence() {
    let assessor = signer(102);
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(2, &assessor, &[ProviderCapability::CreditAssessor], None),
    );
    let before = book.clone();
    assert_eq!(
        book.set_provider_status(provider_status(2, ProviderStatus::Suspended, 75, 0, 12), 11),
        Err(AethelError::OutsideValidityWindow)
    );
    assert_eq!(book, before);
    let request = provider_status(2, ProviderStatus::Suspended, 75, 0, 10);
    book.set_provider_status(request.clone(), 11).unwrap();
    assert_eq!(
        book.provider(&id(2)).unwrap().status,
        ProviderStatus::Suspended
    );
    let accepted = book.clone();
    assert!(book.set_provider_status(request, 12).is_err());
    assert_eq!(book, accepted);
}

#[test]
fn guarantor_can_release_only_its_own_unbound_guarantee() {
    let attestor = signer(101);
    let assessor = signer(102);
    let guarantor = signer(103);
    let rail = TestRail::default();
    rail.with_hold(backing(63)).with_hold(backing(89));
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
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, true, false));
    book.record_credit_decision(signed_decision(&book, &assessor, 51, 52, 50, 57), 45)
        .unwrap();
    book.record_guarantee(
        &rail,
        signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 63, 67),
        46,
    )
    .unwrap();

    let release_by = |signer: &SigningKey, provider: u8, guarantee: u8, operation: u8, at: u64| {
        let mut release = GuaranteeRelease {
            operation_id: id(operation),
            guarantee_id: id(guarantee),
            provider_id: id(provider),
            evidence: evidence(83),
            released_at: at,
            signature: Vec::new(),
        };
        sign_artifact(&mut release, signer, 1);
        release
    };
    let released = rail.settle(id(83));
    // Only a guarantor provider may release, and only its own guarantee.
    assert_eq!(
        book.release_guarantee(&rail, release_by(&assessor, 2, 61, 85, 47), &released, 47),
        Err(AethelError::MissingProviderCapability)
    );
    // A release the rail has not settled is refused with the book untouched.
    let before = book.clone();
    assert!(matches!(
        book.release_guarantee(
            &rail,
            release_by(&guarantor, 3, 61, 85, 47),
            &Witness(id(84)),
            47
        ),
        Err(AethelError::Rail(_))
    ));
    assert_eq!(book, before);
    let before = book.clone();
    assert_eq!(
        book.release_guarantee(&rail, release_by(&guarantor, 3, 61, 85, 48), &released, 47),
        Err(AethelError::InvalidGuaranteeRelease)
    );
    assert_eq!(book, before);
    book.release_guarantee(&rail, release_by(&guarantor, 3, 61, 85, 47), &released, 48)
        .unwrap();
    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Released
    );
    // A released guarantee backs nothing and cannot be released twice.
    let witness = rail.settle(id(98));
    assert_eq!(
        book.issue_receivable(
            &rail,
            issuance(&book, Some(id(52)), Some(id(61)), None),
            &witness,
            50
        ),
        Err(AethelError::MismatchedArtifact)
    );
    assert_eq!(
        book.release_guarantee(&rail, release_by(&guarantor, 3, 61, 86, 51), &released, 51),
        Err(AethelError::GuaranteeUnavailable)
    );
    book.validate().unwrap();

    // A bound guarantee is not releasable: it covers a live receivable.
    book.record_guarantee(
        &rail,
        signed_guarantee(&book, &guarantor, 87, 88, 50, 52, 89, 90),
        52,
    )
    .unwrap();
    book.issue_receivable(
        &rail,
        issuance(&book, Some(id(52)), Some(id(88)), None),
        &witness,
        50,
    )
    .unwrap();
    assert_eq!(
        book.release_guarantee(&rail, release_by(&guarantor, 3, 88, 91, 53), &released, 53),
        Err(AethelError::GuaranteeUnavailable)
    );
    book.validate().unwrap();
}

#[test]
fn a_claim_consumes_a_bound_guarantee_only_against_an_attested_default() {
    let attestor = signer(101);
    let assessor = signer(102);
    let guarantor = signer(103);
    let servicer = signer(106);
    let rail = TestRail::default();
    rail.with_hold(backing(63));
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
        16,
        provider(6, &servicer, &[ProviderCapability::Servicer], None),
    );
    register_stream(&mut book, &attestor);
    register_series(&mut book, policy(true, true, false));
    book.record_credit_decision(signed_decision(&book, &assessor, 51, 52, 50, 57), 45)
        .unwrap();
    book.record_guarantee(
        &rail,
        signed_guarantee(&book, &guarantor, 60, 61, 50, 52, 63, 67),
        46,
    )
    .unwrap();
    let witness = rail.settle(id(98));
    book.issue_receivable(
        &rail,
        issuance(&book, Some(id(52)), Some(id(61)), None),
        &witness,
        50,
    )
    .unwrap();

    let claim = |default_attestation_id: u8, at: u64| GuaranteeClaim {
        operation_id: id(110),
        claim_id: id(111),
        guarantee_id: id(61),
        issuance_id: id(91),
        default_attestation_id: id(default_attestation_id),
        claim_amount_commitment: id(64),
        recovery_recipient_commitment: id(112),
        evidence: evidence(113),
        claimed_at: at,
    };
    let consumed = rail.settle(id(113));
    // No default has been attested: nothing to claim against.
    assert_eq!(
        book.claim_guarantee(&rail, claim(120, 55), &consumed, 55),
        Err(AethelError::UnknownDefaultAttestation)
    );

    // The attestor moves the stream to default, the servicer attests it.
    let current = book.stream(&id(20)).unwrap().state.clone();
    let mut defaulted = current.clone();
    defaulted.version += 1;
    defaulted.as_of = 52;
    defaulted.status = StreamStatus::Defaulted;
    let mut transition = aethel_core::StreamTransition {
        operation_id: id(114),
        attestor_provider_id: id(1),
        before_state_root: current.root().unwrap(),
        after_state: defaulted.clone(),
        source_evidence_digest: id(115),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut transition, &attestor, 1);
    book.transition_stream(transition, 52).unwrap();
    let mut attestation = aethel_core::DefaultAttestation {
        operation_id: id(116),
        attestation_id: id(120),
        provider_id: id(6),
        stream_id: id(20),
        stream_state_version: defaulted.version,
        stream_state_root: defaulted.root().unwrap(),
        event_digest: id(117),
        reason_digest: id(118),
        observed_at: 53,
        signature: Vec::new(),
    };
    sign_artifact(&mut attestation, &servicer, 1);
    book.record_default(attestation, 53).unwrap();

    // A later stream transition invalidates the default's bound version/root.
    // The old attestation cannot be used after the stream advances.
    let mut advanced_book = book.clone();
    let before_advance = advanced_book.stream(&id(20)).unwrap().state.clone();
    let mut advanced = before_advance.clone();
    advanced.version += 1;
    advanced.as_of += 1;
    advanced.status = StreamStatus::Closed;
    let mut advance = aethel_core::StreamTransition {
        operation_id: id(121),
        attestor_provider_id: id(1),
        before_state_root: before_advance.root().unwrap(),
        after_state: advanced,
        source_evidence_digest: id(122),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut advance, &attestor, 1);
    advanced_book.transition_stream(advance, 54).unwrap();
    assert_eq!(
        advanced_book.claim_guarantee(&rail, claim(120, 55), &consumed, 55),
        Err(AethelError::InvalidDefaultAttestation)
    );

    // The rail must have consumed the hold; then the guarantee is claimed once.
    let before = book.clone();
    assert!(matches!(
        book.claim_guarantee(&rail, claim(120, 55), &Witness(id(119)), 55),
        Err(AethelError::Rail(_))
    ));
    assert_eq!(book, before);
    book.claim_guarantee(&rail, claim(120, 55), &consumed, 55)
        .unwrap();
    assert_eq!(
        book.guarantees.get(&hex::encode(id(61))).unwrap().status,
        GuaranteeStatus::Claimed
    );
    assert_eq!(
        book.claim_guarantee(&rail, claim(120, 56), &consumed, 56),
        Err(AethelError::InvalidGuaranteeClaim)
    );
    book.validate().unwrap();
    let reloaded: AethelBook =
        serde_json::from_str(&serde_json::to_string(&book).unwrap()).unwrap();
    assert_eq!(reloaded, book);
}

#[test]
fn rejected_hybrid_rotation_preserves_the_entire_provider_book() {
    let old = signer(102);
    let next = signer(112);
    let mut book = AethelBook::default();
    register_provider(
        &mut book,
        10,
        provider(2, &old, &[ProviderCapability::CreditAssessor], None),
    );
    let before = book.clone();
    fn hybrid_mut(
        key: &mut aethel_core::aethel_provider_sdk::ArtifactKey,
    ) -> &mut zkfmi_crypto::key::KeyRecord {
        match key {
            aethel_core::aethel_provider_sdk::ArtifactKey::Hybrid(record) => record,
            aethel_core::aethel_provider_sdk::ArtifactKey::Ed25519 { .. } => {
                panic!("the fixture is hybrid")
            }
        }
    }
    let mut request = provider_rotation(2, &next, &next, 70, 0, 46);
    hybrid_mut(&mut request.next_artifact_key).participant_id =
        zkfmi_crypto::key::ParticipantId::new("wrong-participant").unwrap();
    request
        .sign_possession(&provider_fixture::signer(&next))
        .unwrap();
    assert_eq!(
        book.rotate_provider_key(request, 46),
        Err(AethelError::InvalidProviderKey)
    );
    assert_eq!(book, before);
    let mut request = provider_rotation(2, &next, &next, 70, 0, 46);
    request.signature[64] ^= 1;
    assert_eq!(
        book.rotate_provider_key(request, 46),
        Err(AethelError::InvalidSignature)
    );
    assert_eq!(book, before);
    let mut request = provider_rotation(2, &next, &next, 70, 0, 46);
    request.signature.truncate(64);
    assert_eq!(
        book.rotate_provider_key(request, 46),
        Err(AethelError::InvalidSignature)
    );
    assert_eq!(book, before);
    // Both components must be fresh, even when possession is valid.
    use zkfmi_crypto::{
        backend::{Ed25519Signer, MlDsa65Signer},
        hybrid::signature::HybridSigner,
        traits::Signer,
    };
    let reused_pq = HybridSigner::new(
        Ed25519Signer::from_seed(&next.to_bytes()),
        MlDsa65Signer::from_seed(&old.to_bytes().map(|byte| byte.wrapping_add(73))),
    );
    let mut request = provider_rotation(2, &next, &next, 70, 0, 46);
    hybrid_mut(&mut request.next_artifact_key).public_key = reused_pq.public_key();
    request.sign_possession(&reused_pq).unwrap();
    assert_eq!(
        book.rotate_provider_key(request, 46),
        Err(AethelError::InvalidProviderKey)
    );
    assert_eq!(book, before);
}
