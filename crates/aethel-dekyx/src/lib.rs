//! DeKYX as Aethel's qualification port.
//!
//! Aethel asks a [`QualificationPort`] who stands behind an anonymous line.
//! This crate answers with DeKYX: an issuer directory of key epochs and
//! revocation lists that credential-issuer providers vouch for, and the
//! zero-knowledge presentation a holder makes against the exact request the
//! book built. Issuer trust, key epochs, credential signatures,
//! qualifications, revocation and the proof belong to DeKYX; the port only
//! shapes the request and the stored record.
//!
//! The directory is DeKYX state, not Aethel state. A host persists a
//! [`DeKyxQualification`] next to the Aethel book and applies the two
//! provider-signed operations in [`credential`] to it: a credential-issuer
//! provider registering or rotating its issuer key, and an issuer publishing a
//! revocation list. Both are verified against the Aethel provider registry
//! before the directory changes.

#![forbid(unsafe_code)]

mod credential;

pub use credential::{PublishCredentialStatus, RegisterCredentialIssuer};

use dekyx_core::{
    AnonymousPresentation, DeKyxError, Digest32, EligibilityProvider, EligibilityRequirement,
    Identifier, IssuerDefinition, IssuerDirectory, PresentationContext,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_core::QualificationPort;
use aethel_provider_sdk::{ProviderCapability, ProviderError, ProviderRegistry};
use aethel_types::{
    signed_time_has_arrived, Qualification, QualificationRequest, SubjectBinding, SubjectKind, ZERO,
};

/// Why the port or the directory refused an operation.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DeKyxPortError {
    #[error("DeKYX refused: {0}")]
    DeKyx(DeKyxError),
    #[error("provider check failed: {0}")]
    Provider(ProviderError),
    #[error("credential issuer registration is invalid")]
    InvalidCredentialIssuer,
    #[error("credential status publication is invalid")]
    InvalidCredentialStatus,
    #[error("operation was already applied")]
    Replay,
    #[error("operation is outside the provider's validity window")]
    OutsideValidityWindow,
}

impl From<DeKyxError> for DeKyxPortError {
    fn from(error: DeKyxError) -> Self {
        Self::DeKyx(error)
    }
}

impl From<ProviderError> for DeKyxPortError {
    fn from(error: ProviderError) -> Self {
        Self::Provider(error)
    }
}

/// DeKYX's vocabulary and Aethel's are the same words; the adapter maps
/// them by name so neither crate imports the other's enum.
pub fn subject_kind_to_dekyx(kind: SubjectKind) -> dekyx_core::SubjectKind {
    match kind {
        SubjectKind::Person => dekyx_core::SubjectKind::Person,
        SubjectKind::LegalEntity => dekyx_core::SubjectKind::LegalEntity,
        SubjectKind::Device => dekyx_core::SubjectKind::Device,
        SubjectKind::Service => dekyx_core::SubjectKind::Service,
        SubjectKind::AutonomousAgent => dekyx_core::SubjectKind::AutonomousAgent,
    }
}

pub fn subject_kind_from_dekyx(kind: dekyx_core::SubjectKind) -> SubjectKind {
    match kind {
        dekyx_core::SubjectKind::Person => SubjectKind::Person,
        dekyx_core::SubjectKind::LegalEntity => SubjectKind::LegalEntity,
        dekyx_core::SubjectKind::Device => SubjectKind::Device,
        dekyx_core::SubjectKind::Service => SubjectKind::Service,
        dekyx_core::SubjectKind::AutonomousAgent => SubjectKind::AutonomousAgent,
    }
}

pub fn qualification_to_dekyx(qualification: &Qualification) -> dekyx_core::Qualification {
    dekyx_core::Qualification {
        namespace: qualification.namespace.clone(),
        predicate_digest: qualification.predicate_digest,
    }
}

/// The DeKYX presentation context for one Aethel request. A holder presents
/// against exactly this; the scope is the anonymous line.
pub fn presentation_context(request: &QualificationRequest) -> PresentationContext {
    PresentationContext {
        scope_digest: request.request_id,
        audience_digest: request.audience_digest,
        action_digest: request.action_digest,
        request_digest: request.artifact_digest,
        challenge_nonce: request.challenge_nonce,
        valid_until: request.valid_until,
    }
}

/// What Aethel asks DeKYX to verify for one provider artifact on one
/// anonymous line, once the issuer key epoch is known. Kept public so a
/// holder-side integration can build the same requirement the port checks.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AethelEligibilityRequest {
    pub request_id: Identifier,
    pub issuer_provider_id: Identifier,
    pub issuer_key_epoch: u64,
    pub issuer_namespace_digest: Digest32,
    pub subject_kind: dekyx_core::SubjectKind,
    pub policy_digest: Digest32,
    pub required_qualifications: Vec<dekyx_core::Qualification>,
    pub audience_digest: Digest32,
    pub action_digest: Digest32,
    pub artifact_digest: Digest32,
    pub challenge_nonce: Identifier,
    pub valid_until: u64,
}

impl AethelEligibilityRequest {
    pub fn from_request(request: &QualificationRequest, issuer: &IssuerDefinition) -> Self {
        Self {
            request_id: request.request_id,
            issuer_provider_id: issuer.issuer_id,
            issuer_key_epoch: issuer.key_epoch,
            issuer_namespace_digest: issuer.namespace_digest,
            subject_kind: subject_kind_to_dekyx(request.subject_kind),
            policy_digest: request.policy_digest,
            required_qualifications: request
                .required_qualifications
                .iter()
                .map(qualification_to_dekyx)
                .collect(),
            audience_digest: request.audience_digest,
            action_digest: request.action_digest,
            artifact_digest: request.artifact_digest,
            challenge_nonce: request.challenge_nonce,
            valid_until: request.valid_until,
        }
    }

    pub fn context(&self) -> PresentationContext {
        PresentationContext {
            scope_digest: self.request_id,
            audience_digest: self.audience_digest,
            action_digest: self.action_digest,
            request_digest: self.artifact_digest,
            challenge_nonce: self.challenge_nonce,
            valid_until: self.valid_until,
        }
    }

    pub fn requirement(&self) -> EligibilityRequirement {
        EligibilityRequirement {
            issuer_id: self.issuer_provider_id,
            issuer_key_epoch: self.issuer_key_epoch,
            issuer_namespace_digest: self.issuer_namespace_digest,
            subject_kind: self.subject_kind,
            scope_digest: self.request_id,
            policy_digest: self.policy_digest,
            required_qualifications: self.required_qualifications.clone(),
        }
    }
}

/// DeKYX state for one Aethel deployment: the issuer key epochs and
/// revocation lists that credential-issuer providers vouch for.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeKyxQualification {
    #[serde(default, skip_serializing_if = "IssuerDirectory::is_empty")]
    pub directory: IssuerDirectory,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub used_operations: std::collections::BTreeSet<String>,
}

impl DeKyxQualification {
    pub fn is_empty(&self) -> bool {
        self.directory.is_empty() && self.used_operations.is_empty()
    }

    /// The credential-issuer provider a presentation claims. The book checks
    /// that provider's capability and passes the id back through the port.
    pub fn issuer_provider_of(presentation: &AnonymousPresentation) -> Identifier {
        presentation.credential.issuer_id
    }

    /// Records the issuer key a credential-issuer provider vouches for, or
    /// rotates that provider's issuer key to a higher epoch. The request is
    /// verified against `providers` (capability and signature) first.
    pub fn register_credential_issuer<P: ProviderRegistry>(
        &mut self,
        providers: &P,
        request: RegisterCredentialIssuer,
        now: u64,
    ) -> Result<[u8; 32], DeKyxPortError> {
        let statement = providers.verify_artifact(&request, now)?;
        let provider = providers.active_provider(
            &request.provider_id,
            ProviderCapability::CredentialIssuer,
            now,
        )?;
        if request.issuer.valid_from < provider.valid_from
            || request.issuer.valid_until > provider.valid_until
        {
            return Err(DeKyxPortError::OutsideValidityWindow);
        }
        self.ensure_unused(&request.operation_id)?;
        let already_registered = self
            .directory
            .registry()
            .definitions()
            .any(|issuer| issuer.issuer_id == request.provider_id);
        match (already_registered, request.previous_epochs_valid_until) {
            (false, None) => self.directory.register_issuer(request.issuer)?,
            (true, Some(previous_valid_until)) => self
                .directory
                .rotate_key(request.issuer, previous_valid_until)?,
            _ => return Err(DeKyxPortError::InvalidCredentialIssuer),
        }
        self.consume(&request.operation_id);
        Ok(statement)
    }

    /// Accepts an issuer-signed revocation status list for a registered
    /// issuer key epoch. DeKYX enforces the signature and monotone epoch.
    pub fn publish_credential_status(
        &mut self,
        request: PublishCredentialStatus,
        now: u64,
    ) -> Result<[u8; 32], DeKyxPortError> {
        let statement = request.statement()?;
        self.ensure_unused(&request.operation_id)?;
        if !signed_time_has_arrived(request.status_list.effective_at, now) {
            return Err(DeKyxPortError::OutsideValidityWindow);
        }
        self.directory.publish_status_list(request.status_list)?;
        self.consume(&request.operation_id);
        Ok(statement)
    }

    fn ensure_unused(&self, operation_id: &Identifier) -> Result<(), DeKyxPortError> {
        if *operation_id == ZERO
            || self
                .used_operations
                .contains(&aethel_types::id_key(operation_id))
        {
            return Err(DeKyxPortError::Replay);
        }
        Ok(())
    }

    fn consume(&mut self, operation_id: &Identifier) {
        self.used_operations
            .insert(aethel_types::id_key(operation_id));
    }
}

impl QualificationPort for DeKyxQualification {
    type Presentation = AnonymousPresentation;
    type Error = DeKyxError;

    fn verify(
        &self,
        request: &QualificationRequest,
        presentation: &AnonymousPresentation,
        now: u64,
    ) -> Result<SubjectBinding, DeKyxError> {
        if presentation.credential.issuer_id != request.issuer_provider_id {
            return Err(DeKyxError::RequirementMismatch);
        }
        let issuer = self
            .directory
            .issuer(
                &presentation.credential.issuer_id,
                presentation.credential.issuer_key_epoch,
            )?
            .clone();
        if !issuer.active_for(subject_kind_to_dekyx(request.subject_kind), now) {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        if request
            .accepted_issuer_namespace_digest
            .is_some_and(|namespace| namespace != issuer.namespace_digest)
        {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        let eligibility = AethelEligibilityRequest::from_request(request, &issuer);
        let verifier = self.directory.verifier(
            &eligibility.issuer_provider_id,
            eligibility.issuer_key_epoch,
        )?;
        let context = eligibility.context();
        let verified =
            verifier.verify_eligibility(&eligibility.requirement(), &context, presentation, now)?;
        if verified.issuer_id != eligibility.issuer_provider_id
            || verified.issuer_key_epoch != eligibility.issuer_key_epoch
            || verified.issuer_namespace_digest != eligibility.issuer_namespace_digest
            || verified.subject_kind != eligibility.subject_kind
        {
            return Err(DeKyxError::RequirementMismatch);
        }
        Ok(SubjectBinding {
            request_id: request.request_id,
            issuer_provider_id: verified.issuer_id,
            issuer_key_epoch: verified.issuer_key_epoch,
            issuer_namespace_digest: verified.issuer_namespace_digest,
            subject_kind: subject_kind_from_dekyx(verified.subject_kind),
            subject_commitment: verified.subject_commitment,
            scope_digest: request.request_id,
            policy_digest: verified.policy_digest,
            subject_nullifier: verified.subject_nullifier,
            proof_digest: verified.proof_digest,
            subject_line_id: verified.subject_line_id,
            valid_until: verified.valid_until,
        })
    }
}
