use std::collections::{BTreeMap, BTreeSet};

use aethel_core::{
    ConfidentialArtifact, CreditDecision, DefaultAttestation, GuaranteeAuthority, GuaranteeBacking,
    GuaranteeClaim, GuaranteeCommitment, GuaranteeRelease, GuaranteeStatus, LossLayer,
    ProviderCapability, ProviderDefinition, ProviderStatus, ReceivableIssuance, ReceivableSeries,
    ReceivableStatus, RegisterProvider, RegisterSeries, RegisterStream, SeriesPolicy,
    SettlementEvidence, StreamState, StreamStatus, StreamTransition,
};
use aethel_dekyx::{presentation_context, PublishCredentialStatus, RegisterCredentialIssuer};
use dekyx_core::{
    AnonymousPresentation, Credential, CredentialIssuer, CredentialRequest, CredentialWitness,
    IssuerDefinition, IssuerStatus, Qualification, SubjectKind,
};

use crate::{
    collateral::{claim_intent, settlement_digest, GuaranteeFunding, GuaranteeSettlement},
    rail::defmi_rail_id,
};
use aethel_provider_sdk::{test_support as provider_fixture, SignedArtifact};
use aethel_zkpi::{
    deal_quorum, frost,
    receivable::{
        digest_for as receivable_digest, eligibility_relation_digest, ProviderReference,
        ReceivableExecutionContext, ReceivableInstruction, ReceivableOperation,
        ELIGIBILITY_REMAINING_CONTEXT,
    },
    receivable_wire, Bounds, PartialInstruction, AMOUNT_RANGE_CONTEXT, DEFAULT_DOMAIN,
    PRICE_RANGE_CONTEXT,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::{ristretto::RistrettoPoint, scalar::Scalar, traits::Identity};
use deccp_core::{
    confidential_guarantee_facility_approval_digest, AuthorityMember, AuthoritySet,
    CcpCapitalization, ConfidentialGuaranteeFacility, EligibilityAttestation,
    GuaranteeFacilityStatus, GuaranteeHoldStatus, ParticipantAdmission,
    QuorumApproval as DeccpQuorumApproval,
};
use defmi::{
    facility::{NodeApproval, QuorumApproval, QuorumAuthorizer},
    note_chain::NoteOutput,
    notes::{NoteLedger, RecoverySlot, Wallet},
    participant::{
        ParticipantKeys, ParticipantRecord, ParticipantRole, ParticipantStatus, PurposeKey,
        RegisterParticipant, RegistryConfiguration,
    },
    settlement_verifier::SettlementVerifierConfig,
};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zkfmi_zk::pedersen::Pedersen;
use zkpi_proofs::threshold_range::{
    deal_bits, joint_prove_range_from_contributions, ThresholdRangeProof,
};

use crate::{
    execution::deccp::{
        capital_lock_tag, default_fund_lock_tag, initial_facility_state, membership_context,
        membership_scope_digest, ClearingBookRegistration, GuaranteeFacilityRegistration,
    },
    state::{
        id_key, AssetRecord, CreditFacilityRecord, CreditHoldRecord, GuarantorRecord, NoteRecord,
        SettlementVerifierRecord, State,
    },
    transaction::TransactionEnvelope,
};

pub(super) fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

pub(super) fn committee() -> (
    QuorumAuthorizer,
    BTreeMap<String, defmi::governance::GovernanceSigner>,
) {
    let signers = (0u8..3)
        .map(|index| {
            (
                format!("node-{index}"),
                defmi::governance::GovernanceSigner::generate(
                    &format!("node-{index}"),
                    0,
                    i64::MAX as u64,
                )
                .unwrap(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let nodes = signers
        .iter()
        .map(|(node, key)| (node.clone(), key.verifying_key()))
        .collect();
    (
        QuorumAuthorizer::new(nodes, 2, 1, "aethel-test-chain").unwrap(),
        signers,
    )
}

pub(super) fn approval_json(approval: &QuorumApproval) -> Value {
    json!({
        "statement": hex::encode(approval.statement),
        "signerEpoch": approval.signer_epoch,
        "suite": approval.suite,
        "committeeDigest": hex::encode(approval.committee_digest),
        "domain": approval.domain,
        "beforeRoot": hex::encode(approval.before_root),
        "approvals": approval.approvals.iter().map(|signed: &NodeApproval| json!({
            "nodeID": signed.node_id,
            "signature": hex::encode(&signed.signature),
        })).collect::<Vec<_>>(),
    })
}

pub(super) fn rpc_value<T: Serialize>(request: &T) -> Value {
    fn convert(value: &mut Value) {
        match value {
            Value::Array(values)
                if matches!(values.len(), 32 | 64 | 1984 | 3373)
                    && values.iter().all(Value::is_u64) =>
            {
                let bytes = values
                    .iter()
                    .map(|value| value.as_u64().unwrap() as u8)
                    .collect::<Vec<_>>();
                *value = Value::String(hex::encode(bytes));
            }
            Value::Array(values) => values.iter_mut().for_each(convert),
            Value::Object(map) => map.values_mut().for_each(convert),
            _ => {}
        }
    }
    let mut value = serde_json::to_value(request).unwrap();
    convert(&mut value);
    value
}

pub(super) fn apply_request<T: Serialize>(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    request: &T,
    statement: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    apply_fields(
        state,
        authorizer,
        signers,
        method,
        vec![("request", rpc_value(request))],
        statement,
        timestamp,
    )
}

/// Applies one transaction whose parameters are `fields` plus the committee
/// approval and the expected state root.
pub(super) fn apply_fields(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    fields: Vec<(&str, Value)>,
    statement: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    let before = state.root();
    let approval = authorizer.approve(statement, before, signers)?;
    let mut params = serde_json::Map::new();
    for (name, value) in fields {
        params.insert(name.to_owned(), value);
    }
    params.insert("approval".to_owned(), approval_json(&approval));
    params.insert(
        "expectedBeforeRoot".to_owned(),
        Value::String(hex::encode(before)),
    );
    let transaction = TransactionEnvelope::new(method, Value::Object(params))?.encode()?;
    state.apply(&transaction, authorizer, timestamp)?;
    Ok(())
}

/// A DeFMI cash note locked for one DeCCP purpose; returns its id and value
/// commitment, which DeCCP records as the lock and its proof digest.
pub(super) fn locked_cash_note(
    state: &mut State,
    seed: u64,
    lock_id: [u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut note = NoteOutput {
        note_id: [0; 32],
        asset_id: id(20),
        one_time: RistrettoPoint::mul_base(&Scalar::from(seed))
            .compress()
            .to_bytes(),
        value_commitment: RistrettoPoint::mul_base(&Scalar::from(seed + 1))
            .compress()
            .to_bytes(),
        ephemeral: RistrettoPoint::mul_base(&Scalar::from(seed + 2))
            .compress()
            .to_bytes(),
        encrypted_opening: defmi::notes::NoteOpening::Recipient(
            zkfmi_crypto::test_support::note_envelope(),
        ),
        lock_id,
    };
    note.note_id = note.derived_id().unwrap();
    note.validate().unwrap();
    state.notes.insert(
        id_key(&note.note_id),
        NoteRecord {
            asset_id: note.asset_id,
            one_time: note.one_time,
            value_commitment: note.value_commitment,
            ephemeral: note.ephemeral,
            encrypted_opening: note.encrypted_opening.clone(),
            lock_id: note.lock_id,
        },
    );
    (note.note_id, note.value_commitment)
}

#[allow(clippy::too_many_arguments)]
fn apply_confidential_request<T: Serialize, P: Serialize>(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    request: &T,
    subject_proof: &P,
    statement: [u8; 32],
    timestamp: u64,
) -> Result<(), String> {
    let before = state.root();
    let approval = authorizer.approve(statement, before, signers)?;
    let transaction = TransactionEnvelope::new(
        method,
        json!({
            "request": rpc_value(request),
            "subjectProof": rpc_value(subject_proof),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(before),
        }),
    )?
    .encode()?;
    state.apply(&transaction, authorizer, timestamp)?;
    Ok(())
}

fn dekyx_presentation(
    state: &State,
    credential: &Credential,
    witness: &CredentialWitness,
    qualification: &Qualification,
    artifact: ConfidentialArtifact<'_>,
) -> AnonymousPresentation {
    AnonymousPresentation::create(
        credential.clone(),
        witness,
        presentation_context(
            &state
                .aethel
                .qualification_request(artifact, id(212))
                .unwrap(),
        ),
        std::slice::from_ref(qualification),
        &mut OsRng,
    )
    .unwrap()
}

fn credit_backing(decision: &CreditDecision) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"AETHEL:CREDIT-BACKING:v1");
    hash.update(decision.model_digest);
    hash.update(decision.policy_digest);
    hash.update(decision.proof_digest.unwrap_or([0; 32]));
    hash.finalize().into()
}

fn apply_receivable_request(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    request: &ReceivableIssuance,
    zkpi: &[u8],
    timestamp: u64,
) -> Result<(), String> {
    let before = state.root();
    let statement = request.statement().map_err(|error| error.to_string())?;
    let approval = authorizer.approve(statement, before, signers)?;
    let transaction = TransactionEnvelope::new(
        "defmivm.issueAethelReceivable",
        json!({
            "request": rpc_value(request),
            "zkpi": BASE64.encode(zkpi),
            "approval": approval_json(&approval),
            "expectedBeforeRoot": hex::encode(before),
        }),
    )?
    .encode()?;
    state.apply(&transaction, authorizer, timestamp)?;
    Ok(())
}

fn frost_key_packages(
    shares: BTreeMap<frost::Identifier, frost::keys::SecretShare>,
) -> BTreeMap<frost::Identifier, frost::keys::KeyPackage> {
    shares
        .into_iter()
        .map(|(identifier, share)| {
            (
                identifier,
                frost::keys::KeyPackage::try_from(share).unwrap(),
            )
        })
        .collect()
}

fn frost_sign(
    keys: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public: &frost::keys::PublicKeyPackage,
    message: &[u8],
) -> frost::Signature {
    let selected = keys.keys().take(3).copied().collect::<Vec<_>>();
    let mut nonces = BTreeMap::new();
    let commitments = selected
        .iter()
        .map(|identifier| {
            let (nonce, commitment) =
                frost::round1::commit(keys[identifier].signing_share(), &mut OsRng);
            nonces.insert(*identifier, nonce);
            (*identifier, commitment)
        })
        .collect();
    let package = frost::SigningPackage::new(commitments, message);
    let shares = selected
        .iter()
        .map(|identifier| {
            (
                *identifier,
                frost::round2::sign(&package, &nonces[identifier], &keys[identifier]).unwrap(),
            )
        })
        .collect();
    frost::aggregate(&package, &shares, public).unwrap()
}

fn fund_guarantee(
    state: &mut State,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    provider_signer: &SigningKey,
    recovery_wallet: &Wallet,
    guarantee_id: [u8; 32],
    coverage: RistrettoPoint,
) -> ([u8; 32], RistrettoPoint, RecoverySlot) {
    let (owner_shares, owner_public) = deal_quorum(3, 2, &mut OsRng).unwrap();
    let owner_keys = frost_key_packages(owner_shares);
    let source_handle: [u8; 32] = owner_public
        .verifying_key()
        .serialize()
        .unwrap()
        .try_into()
        .unwrap();
    let commitment_key = Pedersen::new(b"qomm:defmi:v1");
    let source_before = commitment_key.commit(&Scalar::from(200u64), &Scalar::from(100u64));
    state.accounts.insert(
        id_key(&source_handle),
        defmi_avalanche_vm::state::AccountRecord {
            asset_id: id(20),
            commitment: source_before.compress().to_bytes(),
            sequence: 0,
        },
    );
    let recovery_slot = RecoverySlot::new(&recovery_wallet.address, &mut OsRng);
    let request = GuaranteeFunding {
        operation_id: id(245),
        guarantee_id,
        source_handle,
        source_sequence: 0,
        source_before: source_before.compress().to_bytes(),
        recovery_slot: recovery_slot.clone(),
    };
    let statement = request.statement().unwrap();
    let coverage_blinding = Scalar::from(72u64);
    let source_proof = crate::onchain_servicing::prove_amount(
        crate::onchain_servicing::AmountPurpose::FundingBalance { statement },
        100,
        Scalar::from(100u64) - coverage_blinding,
    )
    .unwrap();
    let coverage_proof = crate::onchain_servicing::prove_amount(
        crate::onchain_servicing::AmountPurpose::FundingCoverage { statement },
        100,
        coverage_blinding,
    )
    .unwrap();
    // Both consents name the parent root, so they are signed per ledger.
    let fields = |ledger: &State| {
        let consent = request
            .owner_message(ledger.root(), coverage.compress().to_bytes(), id(85))
            .unwrap();
        let owner_signature = frost_sign(&owner_keys, &owner_public, &consent)
            .serialize()
            .unwrap();
        let provider = ledger.aethel.provider(&id(83)).unwrap();
        let provider_signature = aethel_provider_sdk::sign_provider_statement(
            &provider_fixture::signer(provider_signer),
            &provider.artifact_key,
            &provider.provider_id,
            &consent,
        )
        .unwrap();
        vec![
            ("request", rpc_value(&request)),
            ("sourceProof", rpc_value(&source_proof)),
            ("coverageProof", rpc_value(&coverage_proof)),
            ("ownerSignature", json!(owner_signature)),
            ("providerSignature", json!(provider_signature)),
        ]
    };
    let method = "defmivm.issueAethelGuaranteeFunding";
    // The guarantor's consent is new work under its provider key. A suspended
    // DeFMI participant's key authorizes none, on this path as on the others.
    let mut suspended = with_suspended_participant(state);
    let refused_fields = fields(&suspended);
    let refused = apply_fields(
        &mut suspended,
        authorizer,
        signers,
        method,
        refused_fields,
        statement,
        25,
    )
    .unwrap_err();
    assert_eq!(refused, "Aethel references an inactive DeFMI participant");
    let accepted_fields = fields(state);
    apply_fields(
        state,
        authorizer,
        signers,
        method,
        accepted_fields,
        statement,
        25,
    )
    .unwrap();
    (source_handle, source_before - coverage, recovery_slot)
}

fn threshold_range(
    key: &Pedersen,
    value: u64,
    blinding: Scalar,
    bits: usize,
    context: &[u8],
) -> ThresholdRangeProof {
    let parties = [1_usize, 2, 3, 4, 5, 6, 7];
    let dealt = deal_bits(key, value, &blinding, bits, &parties, 2, &mut OsRng).unwrap();
    let quorum = [1_usize, 4, 7];
    let contributions = quorum
        .iter()
        .map(|party| dealt.node_contribution(*party).unwrap())
        .collect::<Vec<_>>();
    joint_prove_range_from_contributions(key, &contributions, &quorum, context, &mut OsRng)
        .unwrap()
        .0
}

pub(super) fn purpose_key(seed: u8) -> (PurposeKey, SigningKey) {
    let key = SigningKey::from_bytes(&id(seed));
    (
        PurposeKey {
            public_key: key.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&key.to_bytes()),
            ),
            epoch: 1,
        },
        key,
    )
}

/// The ledger as a registry control command leaves it once the DeFMI
/// participant behind every provider in these tests is suspended.
pub(super) fn with_suspended_participant(state: &State) -> State {
    let mut suspended = state.clone();
    suspended
        .participant_registry
        .participants
        .get_mut(&id_key(&id(6)))
        .unwrap()
        .status = ParticipantStatus::Suspended;
    suspended
}

pub(super) fn base_state() -> (State, SigningKey) {
    let mut state = State::default();
    state
        .participant_registry
        .configure(RegistryConfiguration {
            operation_id: id(1),
            domain_id: id(2),
            template_digest: id(3),
            schema_digest: id(4),
            template_version: 1,
        })
        .unwrap();
    let (admin, _) = purpose_key(10);
    let (settlement, _) = purpose_key(11);
    let (quote, quote_signer) = purpose_key(12);
    let (mpc_input, _) = purpose_key(13);
    let (emergency, _) = purpose_key(14);
    state
        .participant_registry
        .register_participant(
            RegisterParticipant {
                operation_id: id(5),
                participant: ParticipantRecord {
                    participant_id: id(6),
                    legal_entity_credential_commitment: id(7),
                    credential_issuer_id: id(8),
                    credential_scheme_digest: id(9),
                    jurisdiction: "SG".into(),
                    roles: [
                        ParticipantRole::StreamAttestor,
                        ParticipantRole::CreditAssessor,
                        ParticipantRole::Guarantor,
                        ParticipantRole::LiquidityProvider,
                        ParticipantRole::Servicer,
                    ]
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                    keys: ParticipantKeys {
                        admin,
                        settlement,
                        quote,
                        mpc_input,
                        emergency,
                    },
                    policy_digest: id(15),
                    valid_from: 1,
                    valid_until: 1_000,
                    sequence: 0,
                    status: ParticipantStatus::Active,
                },
            },
            10,
        )
        .unwrap();
    state.assets.insert(
        id_key(&id(20)),
        AssetRecord {
            code: "USDC".into(),
            kind: "cash".into(),
            decimals: 6,
            terms_digest: id(21),
            active: true,
        },
    );
    state.assets.insert(
        id_key(&id(22)),
        AssetRecord {
            code: "AETH-STREAM".into(),
            kind: "security".into(),
            decimals: 6,
            terms_digest: id(23),
            active: true,
        },
    );
    state.validate().unwrap();
    (state, quote_signer)
}

#[test]
fn unsecured_legacy_guarantee_claim_is_rejected_without_state_change() {
    guaranteed_receivable_lifecycle(None);
}

#[test]
fn registered_onchain_shortfall_authorizes_the_full_cover_claim_and_allocation() {
    guaranteed_receivable_lifecycle(Some(super::servicing_claim_tests::contract()));
}

fn guaranteed_receivable_lifecycle(collection: Option<crate::onchain_servicing::CollectionTerms>) {
    let (authorizer, signers) = committee();
    let (mut state, quote_signer) = base_state();
    let (credential_admin, _) = purpose_key(205);
    let (credential_settlement, _) = purpose_key(206);
    let (credential_quote, credential_issuer_signer) = purpose_key(207);
    let (credential_mpc_input, _) = purpose_key(208);
    let (credential_emergency, _) = purpose_key(209);
    state
        .participant_registry
        .register_participant(
            RegisterParticipant {
                operation_id: id(200),
                participant: ParticipantRecord {
                    participant_id: id(201),
                    legal_entity_credential_commitment: id(202),
                    credential_issuer_id: id(203),
                    credential_scheme_digest: id(204),
                    jurisdiction: "SG".into(),
                    roles: [ParticipantRole::CredentialIssuer]
                        .into_iter()
                        .collect::<BTreeSet<_>>(),
                    keys: ParticipantKeys {
                        admin: credential_admin,
                        settlement: credential_settlement,
                        quote: credential_quote,
                        mpc_input: credential_mpc_input,
                        emergency: credential_emergency,
                    },
                    policy_digest: id(210),
                    valid_from: 1,
                    valid_until: 1_000,
                    sequence: 0,
                    status: ParticipantStatus::Active,
                },
            },
            10,
        )
        .unwrap();
    let commitment_key = Pedersen::new(b"qomm:defmi:v1");
    let eligible_value = 200u64;
    let eligible_blinding = Scalar::from(71u64);
    let eligible_commitment =
        commitment_key.commit(&Scalar::from(eligible_value), &eligible_blinding);
    let before_pledged = RistrettoPoint::identity();

    let provider = RegisterProvider {
        operation_id: id(30),
        provider: ProviderDefinition {
            provider_id: id(31),
            participant_id: id(6),
            capabilities: [ProviderCapability::StreamAttestor].into_iter().collect(),
            public_key: quote_signer.verifying_key().to_bytes(),
            artifact_key: provider_fixture::key_record(&quote_signer, id(6), 1),
            policy_registry_digest: id(32),
            guarantee_authority: None,
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelProvider",
        &provider,
        provider.statement().unwrap(),
        20,
    )
    .unwrap();

    let mut stream = RegisterStream {
        operation_id: id(33),
        attestor_provider_id: id(31),
        state: StreamState {
            stream_id: id(34),
            kind_digest: id(44),
            payer_commitment: id(35),
            payee_commitment: id(36),
            settlement_asset_id: id(20),
            source_domain_digest: id(37),
            terms_digest: collection
                .as_ref()
                .map(|c| c.digest().unwrap())
                .unwrap_or(id(38)),
            event_root: id(39),
            accrued_commitment: id(40),
            paid_commitment: [0; 32],
            eligible_commitment: eligible_commitment.compress().to_bytes(),
            pledged_commitment: before_pledged.compress().to_bytes(),
            as_of: 21,
            version: 1,
            status: StreamStatus::Active,
        },
        source_evidence_digest: id(42),
        proof_digest: Some(id(43)),
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut stream, &quote_signer);
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelStream",
        &stream,
        stream.statement().unwrap(),
        21,
    )
    .unwrap();
    if let Some(terms) = &collection {
        super::servicing_claim_tests::register(&mut state, &authorizer, &signers, terms);
    }

    let series = RegisterSeries {
        operation_id: id(44),
        series: ReceivableSeries {
            series_id: id(45),
            aethel_domain_id: id(46),
            stream_id: id(34),
            receivable_asset_id: id(22),
            issuer_participant_id: id(6),
            policy: SeriesPolicy {
                requires_credit_decision: true,
                requires_guarantee: true,
                requires_funding_reservation: false,
                requires_confidential_subject: true,
                subject_kind: aethel_core::SubjectKind::LegalEntity,
                required_qualifications: vec![aethel_core::Qualification {
                    namespace: "jp.kyb".into(),
                    predicate_digest: id(218),
                }],
                accepted_issuer_namespace_digest: Some(id(215)),
                accepted_stream_kind: None,
                allow_secondary_transfer: true,
                eligibility_policy_digest: id(47),
                claim_policy_digest: id(48),
            },
            valid_from: 1,
            maturity: 800,
            sequence: 0,
            status: ReceivableStatus::Active,
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelSeries",
        &series,
        series.statement().unwrap(),
        22,
    )
    .unwrap();

    state.guarantors.insert(
        id_key(&id(80)),
        GuarantorRecord {
            kind: "credit_provider".into(),
            name: "Aethel test guarantor".into(),
            public_key: quote_signer.verifying_key().to_bytes(),
            pq_public_key: zkfmi_crypto::traits::Signer::public_key(
                &zkfmi_crypto::test_support::entity_pq_signer(&quote_signer.to_bytes()),
            ),
            risk_policy_digest: id(81),
            active: true,
        },
    );
    let aethel_operator_provider = RegisterProvider {
        operation_id: id(82),
        provider: ProviderDefinition {
            provider_id: id(83),
            participant_id: id(6),
            capabilities: [
                ProviderCapability::CreditAssessor,
                ProviderCapability::Guarantor,
                ProviderCapability::LiquidityProvider,
            ]
            .into_iter()
            .collect(),
            public_key: quote_signer.verifying_key().to_bytes(),
            artifact_key: provider_fixture::key_record(&quote_signer, id(6), 1),
            policy_registry_digest: id(81),
            guarantee_authority: Some(GuaranteeAuthority {
                rail_id: defmi_rail_id(),
                authority_id: id(80),
            }),
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelProvider",
        &aethel_operator_provider,
        aethel_operator_provider.statement().unwrap(),
        23,
    )
    .unwrap();
    let registered_operator = state.aethel.provider(&id(83)).unwrap();
    assert!(registered_operator.has(ProviderCapability::CreditAssessor, 23));
    assert!(registered_operator.has(ProviderCapability::Guarantor, 23));
    assert!(registered_operator.has(ProviderCapability::LiquidityProvider, 23));
    assert!(!registered_operator.has(ProviderCapability::CredentialIssuer, 23));

    let credential_issuer_provider = RegisterProvider {
        operation_id: id(211),
        provider: ProviderDefinition {
            provider_id: id(212),
            participant_id: id(201),
            capabilities: [ProviderCapability::CredentialIssuer].into_iter().collect(),
            public_key: credential_issuer_signer.verifying_key().to_bytes(),
            artifact_key: provider_fixture::key_record(&credential_issuer_signer, id(201), 1),
            policy_registry_digest: id(213),
            guarantee_authority: None,
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelProvider",
        &credential_issuer_provider,
        credential_issuer_provider.statement().unwrap(),
        23,
    )
    .unwrap();
    let registered_credential_issuer = state.aethel.provider(&id(212)).unwrap();
    assert!(registered_credential_issuer.has(ProviderCapability::CredentialIssuer, 23));
    assert!(!registered_credential_issuer.has(ProviderCapability::CreditAssessor, 23));

    // The credential-issuer provider vouches for a DeKYX issuer key that is
    // separate from its own quote key, then publishes an empty status list.
    let dekyx_key = SigningKey::from_bytes(&id(214));
    let dekyx_definition = IssuerDefinition {
        issuer_id: id(212),
        key_epoch: 1,
        public_key: dekyx_key.verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::public_fixture_pq_key(
                &(dekyx_key.verifying_key().to_bytes()),
            ),
        ),
        signature_suite: zkfmi_crypto::suite::Suite::new(
            zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65,
        ),
        supported_subjects: [SubjectKind::LegalEntity].into_iter().collect(),
        namespace_digest: id(215),
        valid_from: 1,
        valid_until: 900,
        status: IssuerStatus::Active,
    };
    let mut issuer_registration = RegisterCredentialIssuer {
        operation_id: id(216),
        provider_id: id(212),
        issuer: dekyx_definition.clone(),
        previous_epochs_valid_until: None,
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut issuer_registration, &credential_issuer_signer);
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelCredentialIssuer",
        &issuer_registration,
        issuer_registration.statement().unwrap(),
        23,
    )
    .unwrap();
    let dekyx_issuer = CredentialIssuer::new(
        dekyx_definition.clone(),
        (dekyx_key).clone(),
        zkfmi_crypto::test_support::public_fixture_pq_key(&(dekyx_key).verifying_key().to_bytes()),
    )
    .unwrap();
    let status_publication = PublishCredentialStatus {
        operation_id: id(217),
        status_list: dekyx_issuer.issue_status_list(1, 1, 900, vec![]).unwrap(),
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelCredentialStatus",
        &status_publication,
        status_publication.statement().unwrap(),
        23,
    )
    .unwrap();
    assert!(state.dekyx.directory.status_list(&id(212), 1).is_some());

    let kyb = Qualification {
        namespace: "jp.kyb".into(),
        predicate_digest: id(218),
    };
    let subject = CredentialWitness::random(vec![kyb.clone()], &mut OsRng).unwrap();
    let credential_request = CredentialRequest {
        credential_id: id(219),
        issuer_id: id(212),
        issuer_key_epoch: 1,
        subject_kind: SubjectKind::LegalEntity,
        subject_commitment: subject.subject_commitment(),
        holder_public_key: subject.holder_public_key(),
        holder_suite: subject.holder_suite(),
        scope_digest: id(53),
        policy_digest: id(47),
        qualifications: vec![kyb.clone()],
        status_epoch: 1,
        valid_from: 1,
        valid_until: 800,
    };
    let subject_credential = dekyx_issuer
        .issue(
            credential_request.clone(),
            subject
                .prove_issuance(&credential_request, &mut OsRng)
                .unwrap(),
        )
        .unwrap();
    // The assessor can sign a DeKYX credential too, but it vouches for no
    // issuer key and the VM must refuse it.
    let assessor_dekyx_key = SigningKey::from_bytes(&id(220));
    let assessor_definition = IssuerDefinition {
        issuer_id: id(83),
        public_key: assessor_dekyx_key.verifying_key().to_bytes(),
        pq_public_key: zkfmi_crypto::traits::Signer::public_key(
            &zkfmi_crypto::test_support::public_fixture_pq_key(
                &(assessor_dekyx_key.verifying_key().to_bytes()),
            ),
        ),
        signature_suite: zkfmi_crypto::suite::Suite::new(
            zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65,
        ),
        ..dekyx_definition.clone()
    };
    let assessor_issuer = CredentialIssuer::new(
        assessor_definition,
        (assessor_dekyx_key).clone(),
        zkfmi_crypto::test_support::public_fixture_pq_key(
            &(assessor_dekyx_key).verifying_key().to_bytes(),
        ),
    )
    .unwrap();
    let assessor_request = CredentialRequest {
        credential_id: id(221),
        issuer_id: id(83),
        ..credential_request.clone()
    };
    let assessor_credential = assessor_issuer
        .issue(
            assessor_request.clone(),
            subject
                .prove_issuance(&assessor_request, &mut OsRng)
                .unwrap(),
        )
        .unwrap();

    let (frost_shares, frost_public) = deal_quorum(7, 3, &mut OsRng).unwrap();
    let frost_keys = frost_key_packages(frost_shares);
    let verifier = SettlementVerifierConfig {
        venue_id: id(49),
        defmi_id: id(50),
        epoch: 1,
        quote_registry_digest: id(51),
        quote_eligibility_bits: 16,
        quote_span_bits: 16,
        amount_bits: 8,
        price_bits: 8,
        max_horizon: 1_000,
        frost_public_package: frost_public.serialize().unwrap(),
        pq_committee: zkfmi_crypto::test_support::committee(
            Sha256::digest(frost_public.serialize().unwrap()).into(),
        ),
        valid_from: 1,
        valid_until: 900,
    };
    let verifier_statement = verifier.statement().unwrap();
    state.settlement_verifiers.insert(
        id_key(&verifier.key()),
        SettlementVerifierRecord {
            venue_id: verifier.venue_id,
            defmi_id: verifier.defmi_id,
            epoch: verifier.epoch,
            quote_registry_digest: verifier.quote_registry_digest,
            quote_eligibility_bits: verifier.quote_eligibility_bits,
            quote_span_bits: verifier.quote_span_bits,
            amount_bits: verifier.amount_bits,
            price_bits: verifier.price_bits,
            max_horizon: verifier.max_horizon,
            frost_public_package: verifier.frost_public_package.clone(),
            pq_committee: verifier.pq_committee.clone(),
            valid_from: verifier.valid_from,
            valid_until: verifier.valid_until,
            statement: verifier_statement,
        },
    );

    let face_value = 100u64;
    let face_blinding = Scalar::from(72u64);
    let face_commitment = commitment_key.commit(&Scalar::from(face_value), &face_blinding);
    let amount_range = threshold_range(
        &commitment_key,
        face_value,
        face_blinding,
        8,
        AMOUNT_RANGE_CONTEXT,
    );
    let price_range = threshold_range(
        &commitment_key,
        face_value,
        face_blinding,
        8,
        PRICE_RANGE_CONTEXT,
    );
    let eligibility_remaining = threshold_range(
        &commitment_key,
        eligible_value - face_value,
        eligible_blinding - face_blinding,
        8,
        ELIGIBILITY_REMAINING_CONTEXT,
    );
    let relation_proof_digest = eligibility_relation_digest(&eligibility_remaining);
    let payer_handle = RistrettoPoint::mul_base(&Scalar::from(73u64));
    let recovery_wallet = Wallet::new(&mut OsRng);
    let owner_handle = recovery_wallet.address.spend;
    state.accounts.insert(
        id_key(&owner_handle.compress().to_bytes()),
        defmi_avalanche_vm::state::AccountRecord {
            asset_id: id(20),
            commitment: RistrettoPoint::identity().compress().to_bytes(),
            sequence: 0,
        },
    );
    let partial = PartialInstruction::from_threshold_ranges(
        &commitment_key,
        &Bounds {
            amount_bits: 8,
            price_bits: 8,
            max_horizon: 1_000,
        },
        face_commitment,
        face_commitment,
        commitment_key.commit(&Scalar::from(3u64), &Scalar::from(75u64)),
        amount_range,
        price_range,
        payer_handle,
        owner_handle,
        500,
        id(52),
        relation_proof_digest,
    )
    .unwrap();
    let base_signature = frost_sign(
        &frost_keys,
        &frost_public,
        &partial.digest_for(DEFAULT_DOMAIN),
    );
    let pq_base = zkfmi_crypto::test_support::approve(
        &verifier.pq_committee,
        &partial.digest_for(DEFAULT_DOMAIN),
        100,
    );
    let base_instruction = partial.sealed_hybrid(base_signature, pq_base);

    let holder_wallet = Wallet::new(&mut OsRng);
    let decoy_wallet = Wallet::new(&mut OsRng);
    let mut holder_ledger = NoteLedger::new(commitment_key.clone(), 8);
    let note = holder_ledger
        .build_note(
            &holder_wallet.address,
            face_value,
            face_commitment,
            &face_blinding,
            &mut OsRng,
        )
        .unwrap();
    let note = NoteOutput::from_note(&note, id(22), [0; 32]).unwrap();
    holder_ledger.add(note.to_note().unwrap());
    let decoy_value = 3u64;
    let decoy_blinding = Scalar::from(79u64);
    let decoy_note = holder_ledger
        .build_note(
            &decoy_wallet.address,
            decoy_value,
            commitment_key.commit(&Scalar::from(decoy_value), &decoy_blinding),
            &decoy_blinding,
            &mut OsRng,
        )
        .unwrap();
    let decoy = NoteOutput::from_note(&decoy_note, id(22), [0; 32]).unwrap();
    holder_ledger.add(decoy_note);
    for output in [&note, &decoy] {
        output.validate().unwrap();
        state.notes.insert(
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
    let receivable_ring = vec![note.clone(), decoy];
    let note_opening = holder_ledger
        .scan(&holder_wallet, &commitment_key)
        .into_iter()
        .find(|(_, opening)| opening.value == face_value)
        .unwrap()
        .1;

    state.credit_facilities.insert(
        id_key(&id(84)),
        CreditFacilityRecord {
            guarantor_id: id(80),
            beneficiary_commitment: id(92),
            rail_asset_id: id(20),
            cap_commitment: face_commitment.compress().to_bytes(),
            available_commitment: [0; 32],
            held_commitment: face_commitment.compress().to_bytes(),
            outstanding_commitment: [0; 32],
            overlimit_commitment: [0; 32],
            collateral_commitment: id(93),
            risk_policy_digest: id(81),
            valid_from: 1,
            valid_until: 900,
            status: "active".into(),
            sequence: 1,
        },
    );
    state.credit_holds.insert(
        id_key(&id(85)),
        CreditHoldRecord {
            facility_id: id(84),
            query_commitment: id(94),
            amount_commitment: face_commitment.compress().to_bytes(),
            expires_at: 800,
            status: "active".into(),
            settlement_digest: [0; 32],
            created_sequence: 1,
            updated_sequence: 1,
        },
    );

    // DeCCP: the clearing book that holds the guarantor's hidden capacity.
    // The DeCCP authorities are a threshold set of their own, separate from
    // the VM committee; the CCP's capital is a cash note locked for it.
    let deccp_keys: Vec<([u8; 32], zkfmi_crypto::hybrid::signature::HybridSigner)> = (1..=2u8)
        .map(|index| {
            (
                id(230 + index),
                zkfmi_crypto::hybrid::signature::HybridSigner::generate().unwrap(),
            )
        })
        .collect();
    let deccp_authorities = AuthoritySet {
        epoch: 1,
        threshold: 2,
        members: deccp_keys
            .iter()
            .map(|(id, key)| authority_member(*id, key))
            .collect(),
    };
    let deccp_approve = |digest: [u8; 32]| {
        DeccpQuorumApproval::sign(
            &deccp_authorities,
            digest,
            &[
                (deccp_keys[0].0, &deccp_keys[0].1),
                (deccp_keys[1].0, &deccp_keys[1].1),
            ],
        )
        .expect("hybrid quorum")
    };
    let (capital_note, capital_commitment) = locked_cash_note(&mut state, 300, capital_lock_tag());
    let clearing_book = ClearingBookRegistration {
        operation_id: id(232),
        authorities: deccp_authorities.clone(),
        capitalization: CcpCapitalization {
            amount: 1_000,
            defmi_lock_id: capital_note,
            proof_digest: capital_commitment,
            valid_until: 900,
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueDeccpClearingBook",
        &clearing_book,
        clearing_book.statement().unwrap(),
        23,
    )
    .unwrap();

    // The guarantor joins DeCCP with a DeKYX credential for the clearing
    // membership scope. DeCCP learns a subject line, a default-fund lock, and
    // the Aethel provider id; the legal entity behind participant 6 stays in
    // the DeFMI registry.
    let member_witness = CredentialWitness::random(vec![kyb.clone()], &mut OsRng).unwrap();
    let membership_request = CredentialRequest {
        credential_id: id(233),
        issuer_id: id(212),
        issuer_key_epoch: 1,
        subject_kind: SubjectKind::LegalEntity,
        subject_commitment: member_witness.subject_commitment(),
        holder_public_key: member_witness.holder_public_key(),
        holder_suite: member_witness.holder_suite(),
        scope_digest: membership_scope_digest(),
        policy_digest: id(234),
        qualifications: vec![kyb.clone()],
        status_epoch: 1,
        valid_from: 1,
        valid_until: 800,
    };
    let membership_credential = dekyx_issuer
        .issue(
            membership_request.clone(),
            member_witness
                .prove_issuance(&membership_request, &mut OsRng)
                .unwrap(),
        )
        .unwrap();
    let (fund_note, fund_commitment) =
        locked_cash_note(&mut state, 310, default_fund_lock_tag(id(83)));
    let mut admission = ParticipantAdmission {
        operation_id: id(235),
        participant_id: id(83),
        settlement_participant_id: id(6),
        eligibility: EligibilityAttestation {
            provider_id: id(212),
            subject_line_id: [0; 32],
            policy_digest: id(234),
            evidence_digest: [0; 32],
            valid_until: 800,
        },
        default_fund_contribution: 100,
        default_fund_defmi_lock_id: fund_note,
        default_fund_proof_digest: fund_commitment,
        admitted_at: 23,
    };
    let membership_presentation = AnonymousPresentation::create(
        membership_credential.clone(),
        &member_witness,
        membership_context(&state.deccp.as_ref().unwrap().book, &admission),
        &[],
        &mut OsRng,
    )
    .unwrap();
    admission.eligibility.subject_line_id = membership_presentation.subject_line_id().unwrap();
    admission.eligibility.evidence_digest = membership_presentation.digest().unwrap();
    let admission_statement = admission.statement_digest().unwrap();
    // A membership credential the assessor signed for itself names an issuer
    // that vouches for no DeKYX key; the VM refuses it before DeCCP sees it.
    let self_issued_request = CredentialRequest {
        credential_id: id(237),
        issuer_id: id(83),
        ..membership_request.clone()
    };
    let self_issued = assessor_issuer
        .issue(
            self_issued_request.clone(),
            member_witness
                .prove_issuance(&self_issued_request, &mut OsRng)
                .unwrap(),
        )
        .unwrap();
    let mut self_vouched = admission.clone();
    self_vouched.eligibility.provider_id = id(83);
    let self_presentation = AnonymousPresentation::create(
        self_issued,
        &member_witness,
        membership_context(&state.deccp.as_ref().unwrap().book, &self_vouched),
        &[],
        &mut OsRng,
    )
    .unwrap();
    self_vouched.eligibility.subject_line_id = self_presentation.subject_line_id().unwrap();
    self_vouched.eligibility.evidence_digest = self_presentation.digest().unwrap();
    let before_self_vouched = state.root();
    assert!(apply_fields(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueDeccpMember",
        vec![
            ("request", rpc_value(&self_vouched)),
            ("subjectProof", rpc_value(&self_presentation)),
            (
                "deccpApproval",
                rpc_value(&deccp_approve(self_vouched.statement_digest().unwrap())),
            ),
        ],
        self_vouched.statement_digest().unwrap(),
        23,
    )
    .is_err());
    assert_eq!(state.root(), before_self_vouched);
    apply_fields(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueDeccpMember",
        vec![
            ("request", rpc_value(&admission)),
            ("subjectProof", rpc_value(&membership_presentation)),
            (
                "deccpApproval",
                rpc_value(&deccp_approve(admission_statement)),
            ),
        ],
        admission_statement,
        23,
    )
    .unwrap();

    // DeCCP clears the DeFMI credit facility as a confidential facility:
    // same id, the cap and beneficiary as commitments, no amount anywhere.
    let facility = ConfidentialGuaranteeFacility {
        facility_id: id(84),
        guarantor_id: id(83),
        beneficiary_subject_line_id: id(92),
        settlement_asset_id: id(20),
        capacity_commitment: face_commitment.compress().to_bytes(),
        latest_facility_state_digest: initial_facility_state(
            id(84),
            state.credit_facilities.get(&id_key(&id(84))).unwrap(),
        ),
        defmi_facility_id: id(84),
        policy_digest: id(48),
        valid_until: 800,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let facility_statement = confidential_guarantee_facility_approval_digest(&id(236), &facility);
    apply_fields(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueDeccpGuaranteeFacility",
        vec![
            (
                "request",
                rpc_value(&GuaranteeFacilityRegistration {
                    operation_id: id(236),
                    facility,
                }),
            ),
            (
                "deccpApproval",
                rpc_value(&deccp_approve(facility_statement)),
            ),
        ],
        facility_statement,
        23,
    )
    .unwrap();

    let current_stream = state.aethel.stream(&id(34)).unwrap().state.clone();
    let mut credit_decision = CreditDecision {
        operation_id: id(180),
        decision_id: id(181),
        request_id: id(53),
        provider_id: id(83),
        series_id: id(45),
        stream_state_version: current_stream.version,
        stream_state_root: current_stream.root().unwrap(),
        model_digest: id(182),
        policy_digest: id(47),
        decision_terms_commitment: current_stream.eligible_commitment,
        proof_digest: Some(id(183)),
        valid_until: 800,
        nonce: id(184),
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut credit_decision, &quote_signer);
    let assessor_subject_proof = dekyx_presentation(
        &state,
        &assessor_credential,
        &subject,
        &kyb,
        ConfidentialArtifact::CreditDecision(&credit_decision),
    );
    let subject_proof = dekyx_presentation(
        &state,
        &subject_credential,
        &subject,
        &kyb,
        ConfidentialArtifact::CreditDecision(&credit_decision),
    );
    let before_unauthorized_issuer = state.root();
    assert!(apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelCreditDecision",
        &credit_decision,
        &assessor_subject_proof,
        credit_decision.statement().unwrap(),
        24,
    )
    .is_err());
    assert_eq!(state.root(), before_unauthorized_issuer);
    apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelCreditDecision",
        &credit_decision,
        &subject_proof,
        credit_decision.statement().unwrap(),
        24,
    )
    .unwrap();
    let private_binding = state.aethel.confidential_subject(&id(53)).unwrap();
    assert_eq!(private_binding.issuer_provider_id, id(212));
    assert_eq!(
        private_binding.subject_commitment,
        subject.subject_commitment()
    );
    assert_eq!(private_binding.subject_nullifier, subject_proof.nullifier);

    let mut guarantee = GuaranteeCommitment {
        operation_id: id(86),
        guarantee_id: id(87),
        request_id: id(53),
        provider_id: id(83),
        series_id: id(45),
        stream_state_version: current_stream.version,
        stream_state_root: current_stream.root().unwrap(),
        credit_decision_id: Some(id(181)),
        backing: GuaranteeBacking {
            rail_id: defmi_rail_id(),
            facility_id: id(84),
            hold_id: id(85),
        },
        coverage_commitment: face_commitment.compress().to_bytes(),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(88),
        claim_policy_digest: id(48),
        proof_digest: Some(id(89)),
        valid_until: 800,
        nonce: id(90),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_provider_artifact(&state, &mut guarantee, &quote_signer);
    let guarantee_subject_proof = dekyx_presentation(
        &state,
        &subject_credential,
        &subject,
        &kyb,
        ConfidentialArtifact::Guarantee(&guarantee),
    );
    assert_eq!(guarantee_subject_proof.nullifier, subject_proof.nullifier);
    assert_ne!(
        guarantee_subject_proof.digest().unwrap(),
        subject_proof.digest().unwrap()
    );
    // The decision's transcript is bound to the decision and cannot be moved
    // onto the guarantee.
    let before_moved_proof = state.root();
    assert!(apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuarantee",
        &guarantee,
        &subject_proof,
        guarantee.statement().unwrap(),
        25,
    )
    .is_err());
    assert_eq!(state.root(), before_moved_proof);
    let mut tampered_subject_proof = guarantee_subject_proof.clone();
    tampered_subject_proof.nullifier[0] ^= 1;
    let before_tamper = state.root();
    assert!(apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuarantee",
        &guarantee,
        &tampered_subject_proof,
        guarantee.statement().unwrap(),
        25,
    )
    .is_err());
    assert_eq!(state.root(), before_tamper);
    apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuarantee",
        &guarantee,
        &guarantee_subject_proof,
        guarantee.statement().unwrap(),
        25,
    )
    .unwrap();
    let guarantor_recovery_wallet = Wallet::new(&mut OsRng);
    let funding_account = collection.as_ref().map(|_| {
        fund_guarantee(
            &mut state,
            &authorizer,
            &signers,
            &quote_signer,
            &guarantor_recovery_wallet,
            id(87),
            face_commitment,
        )
    });

    // DeCCP now holds the reservation for the guarantee: hidden capacity moved
    // by one DeFMI-attested transition, keyed by the guarantee id.
    {
        let book = &state.deccp.as_ref().unwrap().book;
        let hold = book.confidential_guarantee_hold(&id(87)).unwrap();
        assert_eq!(hold.status, GuaranteeHoldStatus::Reserved);
        assert_eq!(hold.defmi_hold_id, id(85));
        assert_eq!(
            hold.coverage_commitment,
            face_commitment.compress().to_bytes()
        );
        assert_eq!(
            book.confidential_guarantee_facility(&id(84))
                .unwrap()
                .sequence,
            1
        );
    }
    // A guarantee on a hold DeCCP does not clear is refused before Aethel
    // records anything.
    state.credit_holds.insert(
        id_key(&id(131)),
        CreditHoldRecord {
            facility_id: id(84),
            query_commitment: id(94),
            amount_commitment: face_commitment.compress().to_bytes(),
            expires_at: 800,
            status: "active".into(),
            settlement_digest: [0; 32],
            created_sequence: 2,
            updated_sequence: 2,
        },
    );
    let mut second_guarantee = GuaranteeCommitment {
        operation_id: id(133),
        guarantee_id: id(130),
        backing: GuaranteeBacking {
            hold_id: id(131),
            ..guarantee.backing
        },
        nonce: id(132),
        signature: Vec::new(),
        ..guarantee.clone()
    };
    sign_provider_artifact(&state, &mut second_guarantee, &quote_signer);
    let second_guarantee_proof = dekyx_presentation(
        &state,
        &subject_credential,
        &subject,
        &kyb,
        ConfidentialArtifact::Guarantee(&second_guarantee),
    );
    apply_confidential_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuarantee",
        &second_guarantee,
        &second_guarantee_proof,
        second_guarantee.statement().unwrap(),
        25,
    )
    .unwrap();
    // The guarantor withdraws the second guarantee once DeFMI released its
    // hold; DeCCP returns the capacity through that receipt and Aethel marks
    // the commitment released. A release without the DeFMI release is refused.
    let mut release = GuaranteeRelease {
        operation_id: id(135),
        guarantee_id: id(130),
        provider_id: id(83),
        evidence: SettlementEvidence {
            rail_id: defmi_rail_id(),
            instruction_digest: id(134),
            settlement_digest: id(134),
            proof_digest: Some(id(136)),
        },
        released_at: 25,
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut release, &quote_signer);
    let before_premature_release = state.root();
    assert!(apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuaranteeRelease",
        &release,
        release.statement().unwrap(),
        25,
    )
    .is_err());
    assert_eq!(state.root(), before_premature_release);
    let released_hold = state.credit_holds.get_mut(&id_key(&id(131))).unwrap();
    released_hold.status = "released".into();
    released_hold.settlement_digest = id(134);
    released_hold.updated_sequence = 3;
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelGuaranteeRelease",
        &release,
        release.statement().unwrap(),
        25,
    )
    .unwrap();
    {
        let book = &state.deccp.as_ref().unwrap().book;
        let hold = book.confidential_guarantee_hold(&id(130)).unwrap();
        assert_eq!(hold.status, GuaranteeHoldStatus::Released);
        assert_eq!(hold.defmi_settlement_receipt, Some(id(134)));
        assert_eq!(
            book.confidential_guarantee_facility(&id(84))
                .unwrap()
                .sequence,
            3
        );
        assert_eq!(
            state
                .aethel
                .guarantees
                .get(&hex::encode(id(130)))
                .unwrap()
                .status,
            GuaranteeStatus::Released
        );
    }

    let before_stream = state.aethel.stream(&id(34)).unwrap().state.clone();
    let after_stream = before_stream
        .valid_issuance_successor(face_commitment.compress().to_bytes())
        .unwrap();
    let context = ReceivableExecutionContext {
        operation: ReceivableOperation::Issue,
        venue_id: verifier.venue_id,
        defmi_id: verifier.defmi_id,
        verifier_epoch: verifier.epoch,
        aethel_domain_id: id(46),
        request_id: id(53),
        action_id: id(54),
        series_id: id(45),
        stream_id: id(34),
        stream_state_version: before_stream.version,
        before_stream_state_root: before_stream.root().unwrap(),
        after_stream_state_root: after_stream.root().unwrap(),
        eligible_commitment: before_stream.eligible_commitment,
        before_pledged_commitment: before_stream.pledged_commitment,
        after_pledged_commitment: after_stream.pledged_commitment,
        receivable_note_id: note.note_id,
        settlement_asset_id: id(20),
        credit: ProviderReference {
            artifact_id: id(181),
            provider_id: id(83),
            backing_id: credit_backing(&credit_decision),
        },
        guarantee: ProviderReference {
            artifact_id: id(87),
            provider_id: id(83),
            backing_id: id(85),
        },
        funding: ProviderReference::absent(),
        policy_digest: id(47),
        relation_proof_digest,
        operation_nullifier: id(55),
        before_aethel_root: state.aethel.root().unwrap(),
    };
    let authorization = frost_sign(
        &frost_keys,
        &frost_public,
        &receivable_digest(&base_instruction, &context, DEFAULT_DOMAIN).unwrap(),
    );
    let zkpi = receivable_wire::encode(&ReceivableInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &verifier.pq_committee,
            &receivable_digest(&base_instruction, &context, DEFAULT_DOMAIN).unwrap(),
            100,
        )),
        instruction: base_instruction,
        context,
        eligibility_remaining: Some(eligibility_remaining),
        authorization,
    });
    let issuance = ReceivableIssuance {
        operation_id: id(56),
        issuance_id: id(54),
        request_id: id(53),
        series_id: id(45),
        receivable_reference: note.note_id,
        owner_commitment: owner_handle.compress().to_bytes(),
        face_value_commitment: face_commitment.compress().to_bytes(),
        before_stream_state_version: before_stream.version,
        before_stream_state_root: before_stream.root().unwrap(),
        after_pledged_commitment: after_stream.pledged_commitment,
        allocation_nullifier: id(55),
        credit_decision_id: Some(id(181)),
        guarantee_id: Some(id(87)),
        funding_quote_id: None,
        evidence: SettlementEvidence {
            rail_id: defmi_rail_id(),
            instruction_digest: Sha256::digest(&zkpi).into(),
            settlement_digest: Sha256::digest(&zkpi).into(),
            proof_digest: Some(relation_proof_digest),
        },
        issued_at: 25,
    };
    apply_receivable_request(&mut state, &authorizer, &signers, &issuance, &zkpi, 25).unwrap();

    let servicer_provider = RegisterProvider {
        operation_id: id(95),
        provider: ProviderDefinition {
            provider_id: id(96),
            participant_id: id(6),
            capabilities: [ProviderCapability::Servicer].into_iter().collect(),
            public_key: quote_signer.verifying_key().to_bytes(),
            artifact_key: provider_fixture::key_record(&quote_signer, id(6), 1),
            policy_registry_digest: id(97),
            guarantee_authority: None,
            valid_from: 1,
            valid_until: 900,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    };
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelProvider",
        &servicer_provider,
        servicer_provider.statement().unwrap(),
        26,
    )
    .unwrap();

    let current_stream = state.aethel.stream(&id(34)).unwrap().state.clone();
    let assessment = collection.as_ref().map(|terms| {
        super::servicing_claim_tests::assess(
            &mut state,
            &authorizer,
            &signers,
            terms,
            &quote_signer,
        )
    });
    let mut defaulted_stream = current_stream.clone();
    defaulted_stream.event_root = id(101);
    defaulted_stream.as_of = 26;
    defaulted_stream.version += 1;
    defaulted_stream.status = StreamStatus::Defaulted;
    let mut stream_transition = StreamTransition {
        operation_id: id(98),
        attestor_provider_id: id(31),
        before_state_root: current_stream.root().unwrap(),
        after_state: defaulted_stream,
        source_evidence_digest: assessment
            .as_ref()
            .map(|a| a.event_digest)
            .unwrap_or(id(99)),
        proof_digest: Some(id(100)),
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut stream_transition, &quote_signer);
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelStreamTransition",
        &stream_transition,
        stream_transition.statement().unwrap(),
        26,
    )
    .unwrap();

    let defaulted_stream = state.aethel.stream(&id(34)).unwrap().state.clone();
    let mut default = DefaultAttestation {
        operation_id: id(102),
        attestation_id: id(103),
        provider_id: id(96),
        stream_id: id(34),
        stream_state_version: defaulted_stream.version,
        stream_state_root: defaulted_stream.root().unwrap(),
        event_digest: assessment
            .as_ref()
            .map(|a| a.event_digest)
            .unwrap_or(id(104)),
        reason_digest: assessment
            .as_ref()
            .map(|a| a.reason_digest)
            .unwrap_or(id(105)),
        observed_at: 27,
        signature: Vec::new(),
    };
    sign_provider_artifact(&state, &mut default, &quote_signer);
    apply_request(
        &mut state,
        &authorizer,
        &signers,
        "defmivm.issueAethelDefault",
        &default,
        default.statement().unwrap(),
        27,
    )
    .unwrap();

    let claim_value = 40u64;
    let claim_blinding = Scalar::from(19u64);
    let claim_commitment = commitment_key.commit(&Scalar::from(claim_value), &claim_blinding);
    let mut claim = GuaranteeClaim {
        operation_id: id(118),
        claim_id: id(117),
        guarantee_id: id(87),
        issuance_id: id(54),
        default_attestation_id: id(103),
        claim_amount_commitment: claim_commitment.compress().to_bytes(),
        recovery_recipient_commitment: owner_handle.compress().to_bytes(),
        evidence: SettlementEvidence {
            rail_id: defmi_rail_id(),
            instruction_digest: [0; 32],
            settlement_digest: [0; 32],
            proof_digest: Some([0; 32]),
        },
        claimed_at: 28,
    };
    let intent = claim_intent(&claim).unwrap();
    let claim_spend = if let Some((_, _, recovery_slot)) = funding_account.as_ref() {
        defmi_avalanche_vm::application_note::ReceivableSpend::build_recovery(
            &holder_ledger,
            note.note_id,
            &receivable_ring,
            id(22),
            [0; 32],
            [0; 32],
            &note_opening,
            &[
                (guarantor_recovery_wallet.address, claim_value),
                (holder_wallet.address, face_value - claim_value),
            ],
            recovery_slot,
            claim_blinding,
            intent,
            &mut OsRng,
        )
        .unwrap()
    } else {
        defmi_avalanche_vm::application_note::ReceivableSpend::build(
            &holder_ledger,
            note.note_id,
            &receivable_ring,
            id(22),
            [0; 32],
            [0; 32],
            &note_opening,
            &[
                (recovery_wallet.address, claim_value),
                (holder_wallet.address, face_value - claim_value),
            ],
            intent,
            &mut OsRng,
        )
        .unwrap()
    };
    let spend_digest = claim_spend.digest().unwrap();
    let settlement_digest = settlement_digest(intent, &claim_spend).unwrap();
    let claim_relation_proof_digest = spend_digest;
    let claim_partial = PartialInstruction::from_threshold_ranges(
        &commitment_key,
        &Bounds {
            amount_bits: 8,
            price_bits: 8,
            max_horizon: 1_000,
        },
        claim_commitment,
        claim_commitment,
        commitment_key.commit(&Scalar::from(3u64), &Scalar::from(115u64)),
        threshold_range(
            &commitment_key,
            claim_value,
            claim_blinding,
            8,
            AMOUNT_RANGE_CONTEXT,
        ),
        threshold_range(
            &commitment_key,
            claim_value,
            claim_blinding,
            8,
            PRICE_RANGE_CONTEXT,
        ),
        RistrettoPoint::mul_base(&Scalar::from(115u64)),
        owner_handle,
        500,
        id(116),
        claim_relation_proof_digest,
    )
    .unwrap();
    let claim_base_signature = frost_sign(
        &frost_keys,
        &frost_public,
        &claim_partial.digest_for(DEFAULT_DOMAIN),
    );
    let pq_claim = zkfmi_crypto::test_support::approve(
        &verifier.pq_committee,
        &claim_partial.digest_for(DEFAULT_DOMAIN),
        100,
    );
    let claim_base = claim_partial.sealed_hybrid(claim_base_signature, pq_claim);
    let claim_context = ReceivableExecutionContext {
        operation: ReceivableOperation::ClaimGuarantee,
        venue_id: verifier.venue_id,
        defmi_id: verifier.defmi_id,
        verifier_epoch: verifier.epoch,
        aethel_domain_id: id(46),
        request_id: id(53),
        action_id: id(117),
        series_id: id(45),
        stream_id: id(34),
        stream_state_version: defaulted_stream.version,
        before_stream_state_root: defaulted_stream.root().unwrap(),
        after_stream_state_root: defaulted_stream.root().unwrap(),
        eligible_commitment: defaulted_stream.eligible_commitment,
        before_pledged_commitment: defaulted_stream.pledged_commitment,
        after_pledged_commitment: defaulted_stream.pledged_commitment,
        receivable_note_id: note.note_id,
        settlement_asset_id: id(20),
        credit: ProviderReference {
            artifact_id: id(181),
            provider_id: id(83),
            backing_id: credit_backing(&credit_decision),
        },
        guarantee: ProviderReference {
            artifact_id: id(87),
            provider_id: id(83),
            backing_id: id(85),
        },
        funding: ProviderReference::absent(),
        policy_digest: id(48),
        relation_proof_digest: claim_relation_proof_digest,
        operation_nullifier: id(117),
        before_aethel_root: state.aethel.root().unwrap(),
    };
    let claim_authorization = frost_sign(
        &frost_keys,
        &frost_public,
        &receivable_digest(&claim_base, &claim_context, DEFAULT_DOMAIN).unwrap(),
    );
    let claim_zkpi = receivable_wire::encode(&ReceivableInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &verifier.pq_committee,
            &receivable_digest(&claim_base, &claim_context, DEFAULT_DOMAIN).unwrap(),
            100,
        )),
        instruction: claim_base,
        context: claim_context,
        eligibility_remaining: None,
        authorization: claim_authorization,
    });
    claim.evidence.instruction_digest = Sha256::digest(&claim_zkpi).into();
    claim.evidence.settlement_digest = settlement_digest;
    claim.evidence.proof_digest = Some(spend_digest);
    let settlement = GuaranteeSettlement {
        spend: claim_spend,
        other_covered: vec![],
        successor_face: None,
    };
    if let Some(a) = &assessment {
        super::servicing_claim_tests::claim(
            &mut state,
            &authorizer,
            &signers,
            &claim,
            &claim_zkpi,
            &settlement,
            a,
            claim_blinding,
            claim_value,
            face_commitment.compress().to_bytes(),
            face_value,
            face_blinding,
        );
    } else {
        let before = state.root();
        assert!(apply_fields(
            &mut state,
            &authorizer,
            &signers,
            "defmivm.issueAethelGuaranteeClaim",
            vec![
                ("request", rpc_value(&claim)),
                ("zkpi", json!(BASE64.encode(&claim_zkpi))),
                ("settlement", rpc_value(&settlement)),
                ("allocations", json!([])),
                (
                    "limitProof",
                    json!({"claimPositiveProof": [], "unusedLimitProof": [], "productProof": []})
                ),
            ],
            claim.statement().unwrap(),
            28,
        )
        .is_err());
        assert_eq!(before, state.root());
    }

    assert!(state.aethel.providers.contains_key(&hex::encode(id(31))));
    assert!(state.aethel.streams.contains_key(&hex::encode(id(34))));
    assert!(state.aethel.series.contains_key(&hex::encode(id(45))));
    assert!(state.aethel.issuances.contains_key(&hex::encode(id(54))));
    assert_eq!(
        state
            .aethel
            .guarantees
            .get(&hex::encode(id(87)))
            .unwrap()
            .status,
        if collection.is_some() {
            GuaranteeStatus::Claimed
        } else {
            GuaranteeStatus::Bound
        }
    );
    assert_eq!(
        state
            .aethel
            .guarantee_claims
            .contains_key(&hex::encode(id(117))),
        collection.is_some()
    );
    assert_eq!(
        state
            .aethel
            .stream(&id(34))
            .unwrap()
            .state
            .pledged_commitment,
        face_commitment.compress().to_bytes()
    );
    assert_eq!(state.aethel.stream(&id(34)).unwrap().state.version, 3);
    // Ten Aethel transactions, the DeKYX issuer registration and status
    // publication, the three DeCCP transactions, and the second guarantee
    // with its release.
    assert_eq!(
        state.transition_count,
        if collection.is_some() { 24 } else { 18 }
    );
    state.validate().unwrap();

    let clearing = state.deccp.as_ref().unwrap();
    let consumed = clearing.book.confidential_guarantee_hold(&id(87)).unwrap();
    assert_eq!(consumed.bound_exposure_id, Some(id(54)));
    if let Some((source_handle, balance_after_lock, recovery_slot)) = funding_account {
        assert_eq!(consumed.status, GuaranteeHoldStatus::Consumed);
        assert_eq!(consumed.defmi_settlement_receipt, Some(settlement_digest));
        let returned = commitment_key.commit(&Scalar::from(60u64), &Scalar::from(53u64));
        let expected_source = balance_after_lock + returned;
        assert_eq!(
            state.accounts[&id_key(&source_handle)].commitment,
            expected_source.compress().to_bytes()
        );
        assert_eq!(state.accounts[&id_key(&source_handle)].sequence, 2);
        assert_eq!(
            state.accounts[&id_key(&owner_handle.compress().to_bytes())].commitment,
            claim_commitment.compress().to_bytes()
        );
        assert_eq!(
            state.accounts[&id_key(&owner_handle.compress().to_bytes())].sequence,
            1
        );
        let cash = &state.collateral[&id_key(&id(87))];
        let draw = cash.draw.as_ref().unwrap();
        assert_eq!(draw.paid, claim_commitment.compress().to_bytes());
        assert_eq!(draw.returned, returned.compress().to_bytes());
        let recovery_note = &settlement.spend.outputs[0];
        assert!(cash
            .verify_recovery_output(recovery_note, claim_commitment.compress().to_bytes())
            .is_ok());
        let mut wrong_owner = recovery_note.clone();
        wrong_owner.one_time[0] ^= 1;
        assert!(
            cash.verify_recovery_output(&wrong_owner, claim_commitment.compress().to_bytes())
                .is_err(),
            "a note addressed to a different owner must be rejected"
        );
        let mut wrong_amount = recovery_note.clone();
        wrong_amount.value_commitment[0] ^= 1;
        assert!(
            cash.verify_recovery_output(&wrong_amount, claim_commitment.compress().to_bytes())
                .is_err(),
            "a recovery note with a different amount commitment must be rejected"
        );
        assert_eq!(state.credit_holds[&id_key(&id(85))].status, "consumed");
        assert_eq!(
            state.credit_facilities[&id_key(&id(84))].available_commitment,
            returned.compress().to_bytes()
        );
        assert_eq!(
            state.credit_facilities[&id_key(&id(84))].outstanding_commitment,
            claim_commitment.compress().to_bytes()
        );
        let cursor = &state.servicing.books[&id_key(&id(34))].cursors[0];
        assert_eq!(
            cursor.paid,
            commitment_key
                .commit(&Scalar::from(60u64), &Scalar::from(17u64))
                .compress()
                .to_bytes()
        );
        assert_eq!(cursor.recovered, claim_commitment.compress().to_bytes());
        assert!(state
            .note_serials
            .values()
            .any(|serial| { serial.asset_id == id(22) && serial.statement == settlement_digest }));
        let mut outputs = NoteLedger::new(commitment_key.clone(), 8);
        for output in &settlement.spend.outputs {
            outputs.add(output.to_note().unwrap());
        }
        let mut holder_values = outputs
            .scan(&holder_wallet, &commitment_key)
            .into_iter()
            .map(|(_, opening)| opening.value)
            .collect::<Vec<_>>();
        let mut recovery_values = outputs
            .scan(&guarantor_recovery_wallet, &commitment_key)
            .into_iter()
            .map(|(_, opening)| opening.value)
            .collect::<Vec<_>>();
        holder_values.sort_unstable();
        recovery_values.sort_unstable();
        assert_eq!(holder_values, vec![60]);
        assert_eq!(recovery_values, vec![40]);
        assert_eq!(
            settlement.spend.outputs[0].one_time, recovery_slot.one_time,
            "the first 40-unit receivable output must use the provider-designated recovery slot"
        );
    } else {
        assert_eq!(consumed.status, GuaranteeHoldStatus::Bound);
        assert!(consumed.defmi_settlement_receipt.is_none());
        assert!(!state.collateral.contains_key(&id_key(&id(87))));
    }
    let facility = clearing
        .book
        .confidential_guarantee_facility(&id(84))
        .unwrap();
    assert_eq!(facility.sequence, if collection.is_some() { 4 } else { 3 });
    let member = clearing.book.participant(&id(83)).unwrap();
    assert_eq!(
        member.eligibility.subject_line_id,
        membership_presentation.subject_line_id().unwrap()
    );
    let snapshot = serde_json::to_value(clearing).unwrap();
    for record in [
        &snapshot["confidentialGuaranteeFacilities"][&hex::encode(id(84))],
        &snapshot["confidentialGuaranteeHolds"][&hex::encode(id(87))],
        &snapshot["participants"][&hex::encode(id(83))],
    ] {
        let object = record.as_object().unwrap();
        assert!(object.keys().all(|key| {
            let key = key.to_ascii_lowercase();
            !key.contains("amount")
                && (!key.contains("capacity") || key.ends_with("commitment"))
                && !key.contains("legal")
                && !key.contains("name")
        }));
    }
    let persisted = serde_json::to_string(&snapshot).unwrap();
    assert!(!persisted.contains(&hex::encode(id(7))));
    assert!(!persisted.contains(&hex::encode(id(202))));
    // The clearing book survives the consensus encoding round trip and is
    // rebuilt only through DeCCP's own invariants.
    let encoded = state.encode().unwrap();
    assert_eq!(State::decode(&encoded).unwrap(), state);
}

fn authority_member(
    member_id: [u8; 32],
    signer: &zkfmi_crypto::hybrid::signature::HybridSigner,
) -> AuthorityMember {
    use zkfmi_crypto::{
        key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
        traits::Signer as _,
    };
    AuthorityMember {
        member_id,
        key: KeyRecord {
            participant_id: ParticipantId::new(hex::encode(member_id)).unwrap(),
            key_id: KeyId::new(hex::encode(member_id)).unwrap(),
            suite: signer.suite(),
            key_version: 1,
            purpose: KeyPurpose::Governance,
            public_key: signer.public_key(),
            not_before: 1,
            not_after: 10_000,
            revoked_at: None,
            rotation_proof: None,
            dekyx_binding: None,
        },
    }
}

pub(super) fn sign_provider_artifact<A: SignedArtifact>(
    state: &State,
    artifact: &mut A,
    signer: &SigningKey,
) {
    let provider = state.aethel.provider(&artifact.provider_id()).unwrap();
    let key = provider
        .retired_keys
        .iter()
        .map(|key| &key.artifact_key)
        .chain(std::iter::once(&provider.artifact_key))
        .find(|key| {
            key.pq_public_key().is_some()
                && key.public_key(&signer.verifying_key().to_bytes())[..32]
                    == signer.verifying_key().to_bytes()
        })
        .unwrap_or(&provider.artifact_key);
    let signing_record =
        provider_fixture::key_record(signer, provider.participant_id, key.key_version());
    aethel_provider_sdk::sign_artifact(
        artifact,
        &provider_fixture::signer(signer),
        &signing_record,
    )
    .unwrap();
}
