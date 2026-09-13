//! A qualification port backed by issuer-signed statements.
//!
//! A credential issuer that has verified a subject the conventional way (a
//! KYB file, a registry lookup) signs, for one exact request the book built,
//! that a pseudonymous subject satisfies the request's qualifications. Aethel
//! stores the resulting [`SubjectBinding`] and never the identity. There is
//! no zero-knowledge here: the issuer is trusted for what it signs, exactly as
//! it would be in a paper process, and the book's replay rules still apply.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_core::QualificationPort;
use aethel_types::{
    digest, id_key, is_verifying_key, valid_time, valid_window, verify_key_signature, Commitment,
    Identifier, Qualification, QualificationRequest, SubjectBinding, SubjectKind, ZERO,
};

const ISSUER_KEY_DOMAIN: &[u8] = b"AETHEL:QUALIFICATION:ATTESTED:ISSUER-KEY:v1";
const REQUEST_DOMAIN: &[u8] = b"AETHEL:QUALIFICATION:ATTESTED:REQUEST:v1";
const ATTESTATION_DOMAIN: &[u8] = b"AETHEL:QUALIFICATION:ATTESTED:ATTESTATION:v1";
const LINE_DOMAIN: &[u8] = b"AETHEL:QUALIFICATION:ATTESTED:LINE:v1";

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum QualificationError {
    #[error("qualification record encoding failed")]
    Encoding,
    #[error("issuer key is invalid")]
    InvalidIssuerKey,
    #[error("issuer key is unknown or inactive for this request")]
    IssuerNotAuthorized,
    #[error("attestation signature is invalid")]
    InvalidSignature,
    #[error("attestation is malformed")]
    InvalidAttestation,
    #[error("attestation was not made for this request")]
    RequestMismatch,
    #[error("attestation does not cover the required qualifications")]
    MissingQualification,
    #[error("attestation has expired")]
    Expired,
}

impl From<aethel_types::EncodingError> for QualificationError {
    fn from(_: aethel_types::EncodingError) -> Self {
        Self::Encoding
    }
}

/// The key a credential-issuer provider signs qualification attestations
/// with, at one epoch. Rotation is a new epoch for the same provider.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerKey {
    pub issuer_provider_id: Identifier,
    pub key_epoch: u64,
    pub public_key: [u8; 32],
    pub namespace_digest: Commitment,
    pub subject_kinds: BTreeSet<SubjectKind>,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl IssuerKey {
    pub fn validate(&self) -> Result<(), QualificationError> {
        if [self.issuer_provider_id, self.namespace_digest].contains(&ZERO)
            || self.key_epoch == 0
            || !is_verifying_key(&self.public_key)
            || self.subject_kinds.is_empty()
            || !valid_window(self.valid_from, self.valid_until)
        {
            return Err(QualificationError::InvalidIssuerKey);
        }
        Ok(())
    }

    fn active_for(&self, kind: SubjectKind, now: u64) -> bool {
        self.subject_kinds.contains(&kind) && self.valid_from <= now && now <= self.valid_until
    }
}

/// Registers an issuer key. The host verifies, through its provider registry,
/// that the vouching provider holds the credential-issuer capability and
/// signed the registration; this port records the key.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterIssuerKey {
    pub operation_id: Identifier,
    pub key: IssuerKey,
}

impl RegisterIssuerKey {
    pub fn statement(&self) -> Result<Commitment, QualificationError> {
        if self.operation_id == ZERO {
            return Err(QualificationError::InvalidAttestation);
        }
        self.key.validate()?;
        Ok(digest(ISSUER_KEY_DOMAIN, self)?)
    }
}

/// Digest of the exact request an attestation answers.
pub fn request_digest(request: &QualificationRequest) -> Result<Commitment, QualificationError> {
    Ok(digest(REQUEST_DOMAIN, request)?)
}

/// An issuer's signed statement that one pseudonymous subject satisfies a
/// request. `subject_commitment` is the issuer's stable pseudonym for the
/// subject; `subject_nullifier` is that pseudonym bound to the request scope,
/// so one subject cannot open a second line under the same scope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QualificationAttestation {
    pub issuer_provider_id: Identifier,
    pub key_epoch: u64,
    pub request_digest: Commitment,
    pub subject_kind: SubjectKind,
    pub subject_commitment: Commitment,
    pub subject_nullifier: Identifier,
    pub qualifications: Vec<Qualification>,
    pub valid_until: u64,
    pub signature: Vec<u8>,
}

impl QualificationAttestation {
    pub fn statement(&self) -> Result<Commitment, QualificationError> {
        if [
            self.issuer_provider_id,
            self.request_digest,
            self.subject_commitment,
            self.subject_nullifier,
        ]
        .contains(&ZERO)
            || self.key_epoch == 0
            || !valid_time(self.valid_until)
            || self.qualifications.iter().any(|q| !q.is_well_formed())
        {
            return Err(QualificationError::InvalidAttestation);
        }
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        Ok(digest(ATTESTATION_DOMAIN, &unsigned)?)
    }

    /// Signs the attestation with the issuer's key for `key_epoch`.
    pub fn sign(
        &mut self,
        key: &ed25519_dalek::SigningKey,
    ) -> Result<Commitment, QualificationError> {
        use ed25519_dalek::Signer;
        let statement = self.statement()?;
        self.signature = key.sign(&statement).to_bytes().to_vec();
        Ok(statement)
    }
}

/// Issuer keys the deployment accepts. Persisted by the host.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedQualification {
    /// Keyed by `issuer_provider_id:key_epoch`.
    issuers: BTreeMap<String, IssuerKey>,
    used_operations: BTreeSet<String>,
}

impl AttestedQualification {
    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty()
    }

    pub fn issuer(&self, issuer_provider_id: &Identifier, key_epoch: u64) -> Option<&IssuerKey> {
        self.issuers.get(&Self::key(issuer_provider_id, key_epoch))
    }

    pub fn register(
        &mut self,
        request: RegisterIssuerKey,
    ) -> Result<Commitment, QualificationError> {
        let statement = request.statement()?;
        let key = Self::key(&request.key.issuer_provider_id, request.key.key_epoch);
        if self.issuers.contains_key(&key)
            || !self.used_operations.insert(id_key(&request.operation_id))
        {
            return Err(QualificationError::InvalidIssuerKey);
        }
        self.issuers.insert(key, request.key);
        Ok(statement)
    }

    /// Ends an issuer key: nothing signed under it is accepted from `at` on.
    pub fn retire(
        &mut self,
        issuer_provider_id: &Identifier,
        key_epoch: u64,
        at: u64,
    ) -> Result<(), QualificationError> {
        let key = self
            .issuers
            .get_mut(&Self::key(issuer_provider_id, key_epoch))
            .ok_or(QualificationError::IssuerNotAuthorized)?;
        key.valid_until = at.min(key.valid_until);
        Ok(())
    }

    pub fn validate(&self) -> Result<(), QualificationError> {
        for (key, issuer) in &self.issuers {
            issuer.validate()?;
            if key != &Self::key(&issuer.issuer_provider_id, issuer.key_epoch) {
                return Err(QualificationError::InvalidIssuerKey);
            }
        }
        Ok(())
    }

    fn key(issuer_provider_id: &Identifier, key_epoch: u64) -> String {
        format!("{}:{key_epoch}", id_key(issuer_provider_id))
    }
}

impl QualificationPort for AttestedQualification {
    type Presentation = QualificationAttestation;
    type Error = QualificationError;

    fn verify(
        &self,
        request: &QualificationRequest,
        presentation: &QualificationAttestation,
        now: u64,
    ) -> Result<SubjectBinding, QualificationError> {
        let statement = presentation.statement()?;
        if presentation.issuer_provider_id != request.issuer_provider_id {
            return Err(QualificationError::IssuerNotAuthorized);
        }
        let issuer = self
            .issuer(&presentation.issuer_provider_id, presentation.key_epoch)
            .ok_or(QualificationError::IssuerNotAuthorized)?;
        if !issuer.active_for(request.subject_kind, now)
            || request
                .accepted_issuer_namespace_digest
                .is_some_and(|namespace| namespace != issuer.namespace_digest)
        {
            return Err(QualificationError::IssuerNotAuthorized);
        }
        verify_key_signature(&issuer.public_key, &statement, &presentation.signature)
            .map_err(|_| QualificationError::InvalidSignature)?;
        if presentation.request_digest != request_digest(request)?
            || presentation.subject_kind != request.subject_kind
        {
            return Err(QualificationError::RequestMismatch);
        }
        if presentation.valid_until < now || presentation.valid_until < request.valid_until {
            return Err(QualificationError::Expired);
        }
        if request
            .required_qualifications
            .iter()
            .any(|required| !presentation.qualifications.contains(required))
        {
            return Err(QualificationError::MissingQualification);
        }
        let subject_line_id = digest(
            LINE_DOMAIN,
            &(
                presentation.issuer_provider_id,
                request.request_id,
                request.policy_digest,
                presentation.subject_nullifier,
            ),
        )?;
        Ok(SubjectBinding {
            request_id: request.request_id,
            issuer_provider_id: presentation.issuer_provider_id,
            issuer_key_epoch: presentation.key_epoch,
            issuer_namespace_digest: issuer.namespace_digest,
            subject_kind: presentation.subject_kind,
            subject_commitment: presentation.subject_commitment,
            scope_digest: request.request_id,
            policy_digest: request.policy_digest,
            subject_nullifier: presentation.subject_nullifier,
            proof_digest: statement,
            subject_line_id,
            valid_until: presentation.valid_until,
        })
    }
}
