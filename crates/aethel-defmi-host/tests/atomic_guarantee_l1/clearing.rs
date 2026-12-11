//! Live DeCCP establishment and DeKYX membership registration for the
//! five-validator guarantee acceptance path.

use aethel_dekyx::{PublishCredentialStatus, RegisterCredentialIssuer};
use deccp_core::{
    confidential_guarantee_facility_approval_digest, AuthorityMember, AuthoritySet,
    CcpCapitalization, ConfidentialGuaranteeFacility, EligibilityAttestation,
    GuaranteeFacilityStatus, ParticipantAdmission, QuorumApproval as DeccpApproval,
};
use defmi::note_chain::NoteOutput;
use dekyx_core::{
    AnonymousPresentation, CredentialIssuer, CredentialRequest, CredentialWitness,
    IssuerDefinition, IssuerStatus, Qualification, SubjectKind,
};
use ed25519_dalek::SigningKey;
use rand_core::{CryptoRng, RngCore};
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::native_notes::{capital_lock_tag, default_fund_lock_tag};

const BOOK_DOMAIN: &[u8] = b"AETHEL-DECCP:CLEARING-BOOK:v1";
const MEMBERSHIP_SCOPE_DOMAIN: &[u8] = b"AETHEL-DECCP:CLEARING-MEMBERSHIP-SCOPE:v1";
const MEMBERSHIP_AUDIENCE_DOMAIN: &[u8] = b"AETHEL-DECCP:CLEARING-MEMBERSHIP-AUDIENCE:v1";
const ADMISSION_ACTION_DOMAIN: &[u8] = b"AETHEL-DECCP:ACTION:ADMISSION:v1";
const ADMISSION_REQUEST_DOMAIN: &[u8] = b"AETHEL-DECCP:ADMISSION-REQUEST:v1";
const FACILITY_STATE_DOMAIN: &[u8] = b"AETHEL-DECCP:FACILITY-STATE:v1";

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClearingBookRegistration {
    operation_id: [u8; 32],
    authorities: AuthoritySet,
    capitalization: CcpCapitalization,
}

impl ClearingBookRegistration {
    fn statement(&self) -> Result<[u8; 32], String> {
        self.authorities
            .validate()
            .map_err(|error| error.to_string())?;
        let encoded = serde_json::to_vec(self).map_err(|error| error.to_string())?;
        let mut hash = Sha256::new();
        hash.update(BOOK_DOMAIN);
        hash.update((encoded.len() as u64).to_be_bytes());
        hash.update(encoded);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct GuaranteeFacilityRegistration {
    operation_id: [u8; 32],
    facility: ConfidentialGuaranteeFacility,
}

/// Independent DeCCP authority quorum. Keys remain in memory so the harness
/// can later approve guarantee reservations if the protocol path requires it.
pub struct DeccpAuthorities {
    pub set: AuthoritySet,
    signers: Vec<([u8; 32], zkfmi_crypto::hybrid::signature::HybridSigner)>,
}

impl DeccpAuthorities {
    fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, String> {
        use zkfmi_crypto::{
            key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
            traits::Signer as _,
        };
        let mut signers = Vec::with_capacity(2);
        let mut members = Vec::with_capacity(2);
        for _ in 0..2 {
            let id = fresh_id(rng);
            let signer = zkfmi_crypto::hybrid::signature::HybridSigner::generate()
                .map_err(|error| error.to_string())?;
            let encoded_id = hex::encode(id);
            members.push(AuthorityMember {
                member_id: id,
                key: KeyRecord {
                    participant_id: ParticipantId::new(encoded_id.clone())
                        .map_err(|error| error.to_string())?,
                    key_id: KeyId::new(encoded_id).map_err(|error| error.to_string())?,
                    suite: signer.suite(),
                    key_version: 1,
                    purpose: KeyPurpose::Governance,
                    public_key: signer.public_key(),
                    not_before: 1,
                    not_after: u64::MAX,
                    revoked_at: None,
                    rotation_proof: None,
                    dekyx_binding: None,
                },
            });
            signers.push((id, signer));
        }
        let set = AuthoritySet {
            epoch: 1,
            threshold: 2,
            members,
        };
        set.validate().map_err(|error| error.to_string())?;
        Ok(Self { set, signers })
    }

    pub fn approval(&self, statement: [u8; 32]) -> Result<DeccpApproval, String> {
        let keys = self
            .signers
            .iter()
            .map(|(id, signer)| (*id, signer))
            .collect::<Vec<_>>();
        DeccpApproval::sign(&self.set, statement, &keys).map_err(|error| error.to_string())
    }
}

/// What the harness keeps once the DeCCP, issuer and member registrations
/// have been accepted: the receipt of each, in submission order.
pub struct ClearingSetup {
    pub receipts: Vec<Value>,
}

/// Register the DeKYX issuer/status list, establish the clearing book with
/// accepted locked capital, admit the guarantor against an anonymous DeKYX
/// membership proof and its locked default fund, then bind the existing DeFMI
/// credit facility into DeCCP.
#[allow(clippy::too_many_arguments)]
pub fn setup<F, R>(
    mut submit: F,
    now: u64,
    validity_end: u64,
    credential_issuer_provider_id: [u8; 32],
    credential_issuer_participant_id: [u8; 32],
    credential_issuer_provider_signer: &SigningKey,
    guarantor_provider_id: [u8; 32],
    member_id: [u8; 32],
    settlement_participant_id: [u8; 32],
    member_policy_digest: [u8; 32],
    issuer_namespace_digest: [u8; 32],
    kyb: Qualification,
    capital_locked_note: &NoteOutput,
    capital_amount: u128,
    default_fund_locked_note: &NoteOutput,
    default_fund_amount: u128,
    facility_id: [u8; 32],
    settlement_asset_id: [u8; 32],
    borrower_subject_line_id: [u8; 32],
    capacity_commitment: [u8; 32],
    collateral_commitment: [u8; 32],
    facility_policy_digest: [u8; 32],
    facility_valid_until: u64,
    rng: &mut R,
) -> Result<ClearingSetup, String>
where
    F: FnMut(&str, Value, [u8; 32]) -> Result<Value, String>,
    R: RngCore + CryptoRng,
{
    require_nonzero(&[
        credential_issuer_provider_id,
        credential_issuer_participant_id,
        guarantor_provider_id,
        member_id,
        settlement_participant_id,
        member_policy_digest,
        issuer_namespace_digest,
        facility_id,
        settlement_asset_id,
        borrower_subject_line_id,
        capacity_commitment,
        collateral_commitment,
        facility_policy_digest,
    ])?;
    if capital_amount == 0
        || default_fund_amount == 0
        || validity_end < now
        || facility_valid_until < now
        || capital_locked_note.asset_id != settlement_asset_id
        || capital_locked_note.lock_id != capital_lock_tag()
        || capital_locked_note.value_commitment == [0; 32]
        || default_fund_locked_note.asset_id != settlement_asset_id
        || default_fund_locked_note.lock_id != default_fund_lock_tag(member_id)
        || default_fund_locked_note.value_commitment == [0; 32]
    {
        return Err("DeCCP setup inputs do not match accepted cash locks or validity".into());
    }
    capital_locked_note.validate()?;
    default_fund_locked_note.validate()?;

    let mut receipts = Vec::new();
    let (issuer, issuer_definition) = make_issuer(
        credential_issuer_provider_id,
        issuer_namespace_digest,
        now,
        validity_end,
        rng,
    )?;
    let mut issuer_registration = RegisterCredentialIssuer {
        operation_id: fresh_id(rng),
        provider_id: credential_issuer_provider_id,
        issuer: issuer_definition,
        previous_epochs_valid_until: None,
        signature: Vec::new(),
    };
    let provider_artifact_key = aethel_provider_sdk::test_support::key_record(
        credential_issuer_provider_signer,
        credential_issuer_participant_id,
        1,
    );
    aethel_provider_sdk::sign_artifact(
        &mut issuer_registration,
        &aethel_provider_sdk::test_support::signer(credential_issuer_provider_signer),
        &provider_artifact_key,
    )
    .map_err(|error| error.to_string())?;
    receipts.push(submit(
        "defmivm.issueAethelCredentialIssuer",
        json!({"request": rpc_value(&issuer_registration)?}),
        issuer_registration
            .statement()
            .map_err(|error| error.to_string())?,
    )?);

    let status = PublishCredentialStatus {
        operation_id: fresh_id(rng),
        status_list: issuer
            .issue_status_list(1, now.max(1), validity_end, Vec::new())
            .map_err(|error| error.to_string())?,
    };
    receipts.push(submit(
        "defmivm.issueAethelCredentialStatus",
        json!({"request": rpc_value(&status)?}),
        status.statement().map_err(|error| error.to_string())?,
    )?);

    let authority = DeccpAuthorities::generate(rng)?;
    let book = ClearingBookRegistration {
        operation_id: fresh_id(rng),
        authorities: authority.set.clone(),
        capitalization: CcpCapitalization {
            amount: capital_amount,
            defmi_lock_id: capital_locked_note.note_id,
            proof_digest: capital_locked_note.value_commitment,
            valid_until: validity_end,
        },
    };
    let book_statement = book.statement()?;
    receipts.push(submit(
        "defmivm.issueDeccpClearingBook",
        json!({"request": rpc_value(&book)?}),
        book_statement,
    )?);

    let membership_witness =
        CredentialWitness::random(vec![kyb.clone()], rng).map_err(|error| error.to_string())?;
    let membership_request = CredentialRequest {
        credential_id: fresh_id(rng),
        issuer_id: credential_issuer_provider_id,
        issuer_key_epoch: 1,
        subject_kind: SubjectKind::LegalEntity,
        subject_commitment: membership_witness.subject_commitment(),
        holder_public_key: membership_witness.holder_public_key(),
        holder_suite: membership_witness.holder_suite(),
        scope_digest: Sha256::digest(MEMBERSHIP_SCOPE_DOMAIN).into(),
        policy_digest: member_policy_digest,
        qualifications: vec![kyb],
        status_epoch: 1,
        valid_from: now.max(1),
        valid_until: validity_end,
    };
    let membership_credential = issuer
        .issue(
            membership_request.clone(),
            membership_witness
                .prove_issuance(&membership_request, rng)
                .map_err(|error| error.to_string())?,
        )
        .map_err(|error| error.to_string())?;

    let mut admission = ParticipantAdmission {
        operation_id: fresh_id(rng),
        participant_id: member_id,
        settlement_participant_id,
        eligibility: EligibilityAttestation {
            provider_id: credential_issuer_provider_id,
            subject_line_id: [0; 32],
            policy_digest: member_policy_digest,
            evidence_digest: [0; 32],
            valid_until: validity_end,
        },
        default_fund_contribution: default_fund_amount,
        default_fund_defmi_lock_id: default_fund_locked_note.note_id,
        default_fund_proof_digest: default_fund_locked_note.value_commitment,
        // Admission time is checked for exact equality against the consensus
        // execution timestamp, so refresh it after the earlier registrations.
        admitted_at: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs()
            .max(1),
    };
    let membership_presentation = AnonymousPresentation::create(
        membership_credential.clone(),
        &membership_witness,
        membership_context(capital_locked_note.note_id, &admission),
        &[],
        rng,
    )
    .map_err(|error| error.to_string())?;
    admission.eligibility.subject_line_id = membership_presentation
        .subject_line_id()
        .map_err(|error| error.to_string())?;
    admission.eligibility.evidence_digest = membership_presentation
        .digest()
        .map_err(|error| error.to_string())?;
    let admission_statement = admission
        .statement_digest()
        .map_err(|error| error.to_string())?;
    let member_approval = authority.approval(admission_statement)?;
    receipts.push(submit(
        "defmivm.issueDeccpMember",
        json!({
            "request": rpc_value(&admission)?,
            "subjectProof": rpc_value(&membership_presentation)?,
            "deccpApproval": rpc_value(&member_approval)?,
        }),
        admission_statement,
    )?);

    let facility = ConfidentialGuaranteeFacility {
        facility_id,
        guarantor_id: guarantor_provider_id,
        beneficiary_subject_line_id: borrower_subject_line_id,
        settlement_asset_id,
        capacity_commitment,
        latest_facility_state_digest: facility_state_digest(
            facility_id,
            capacity_commitment,
            collateral_commitment,
        ),
        defmi_facility_id: facility_id,
        policy_digest: facility_policy_digest,
        valid_until: facility_valid_until,
        sequence: 0,
        status: GuaranteeFacilityStatus::Active,
    };
    let facility_registration = GuaranteeFacilityRegistration {
        operation_id: fresh_id(rng),
        facility: facility.clone(),
    };
    let facility_statement = confidential_guarantee_facility_approval_digest(
        &facility_registration.operation_id,
        &facility,
    );
    let facility_approval = authority.approval(facility_statement)?;
    receipts.push(submit(
        "defmivm.issueDeccpGuaranteeFacility",
        json!({
            "request": rpc_value(&facility_registration)?,
            "deccpApproval": rpc_value(&facility_approval)?,
        }),
        facility_statement,
    )?);

    Ok(ClearingSetup { receipts })
}

fn make_issuer<R: RngCore + CryptoRng>(
    issuer_id: [u8; 32],
    namespace_digest: [u8; 32],
    now: u64,
    valid_until: u64,
    rng: &mut R,
) -> Result<(CredentialIssuer, IssuerDefinition), String> {
    let mut secret = [0; 32];
    rng.fill_bytes(&mut secret);
    let key = SigningKey::from_bytes(&secret);
    let pq = zkfmi_crypto::test_support::public_fixture_pq_key(&key.verifying_key().to_bytes());
    let pq_public = zkfmi_crypto::traits::Signer::public_key(&pq);
    let definition = IssuerDefinition {
        issuer_id,
        key_epoch: 1,
        public_key: key.verifying_key().to_bytes(),
        pq_public_key: pq_public,
        signature_suite: zkfmi_crypto::suite::Suite::new(
            zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65,
        ),
        supported_subjects: [SubjectKind::LegalEntity].into_iter().collect(),
        namespace_digest,
        valid_from: now.max(1),
        valid_until,
        status: IssuerStatus::Active,
    };
    let issuer =
        CredentialIssuer::new(definition.clone(), key, pq).map_err(|error| error.to_string())?;
    Ok((issuer, definition))
}

fn membership_context(
    capital_lock: [u8; 32],
    admission: &ParticipantAdmission,
) -> dekyx_core::PresentationContext {
    let mut audience = Sha256::new();
    audience.update(MEMBERSHIP_AUDIENCE_DOMAIN);
    audience.update(capital_lock);
    let mut request = Sha256::new();
    request.update(ADMISSION_REQUEST_DOMAIN);
    request.update(admission.participant_id);
    request.update(admission.settlement_participant_id);
    request.update(admission.eligibility.provider_id);
    request.update(admission.eligibility.policy_digest);
    request.update(admission.eligibility.valid_until.to_be_bytes());
    request.update(admission.default_fund_contribution.to_be_bytes());
    request.update(admission.default_fund_defmi_lock_id);
    request.update(admission.default_fund_proof_digest);
    request.update(admission.admitted_at.to_be_bytes());
    dekyx_core::PresentationContext {
        scope_digest: Sha256::digest(MEMBERSHIP_SCOPE_DOMAIN).into(),
        audience_digest: audience.finalize().into(),
        action_digest: Sha256::digest(ADMISSION_ACTION_DOMAIN).into(),
        request_digest: request.finalize().into(),
        challenge_nonce: admission.operation_id,
        valid_until: admission.eligibility.valid_until,
    }
}

fn facility_state_digest(
    facility_id: [u8; 32],
    capacity_commitment: [u8; 32],
    collateral_commitment: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(FACILITY_STATE_DOMAIN);
    hash.update(facility_id);
    hash.update(capacity_commitment);
    hash.update(collateral_commitment);
    hash.finalize().into()
}

fn rpc_value<T: Serialize>(value: &T) -> Result<Value, String> {
    let mut json = serde_json::to_value(value).map_err(|error| error.to_string())?;
    encode_fixed_bytes(&mut json);
    Ok(json)
}

fn encode_fixed_bytes(value: &mut Value) {
    match value {
        Value::Array(items)
            if [32, 64, 1984, 3309, 3373].contains(&items.len())
                && items.iter().all(Value::is_u64) =>
        {
            *value = Value::String(hex::encode(
                items
                    .iter()
                    .map(|item| item.as_u64().unwrap() as u8)
                    .collect::<Vec<_>>(),
            ));
        }
        Value::Array(items) => items.iter_mut().for_each(encode_fixed_bytes),
        Value::Object(items) => items.values_mut().for_each(encode_fixed_bytes),
        _ => {}
    }
}

fn fresh_id<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
    loop {
        let mut value = [0u8; 32];
        rng.fill_bytes(&mut value);
        if value != [0; 32] {
            return value;
        }
    }
}

fn require_nonzero(values: &[[u8; 32]]) -> Result<(), String> {
    if values.iter().any(|value| *value == [0; 32]) {
        return Err("DeCCP setup contains an all-zero identifier or commitment".into());
    }
    Ok(())
}
