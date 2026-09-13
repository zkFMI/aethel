//! Rail-neutral vocabulary for who stands behind an anonymous receivable line.
//!
//! Aethel never stores a legal name. A qualification port (DeKYX, or a
//! conventional signed KYB result) verifies a presentation against a
//! [`QualificationRequest`] and returns a [`SubjectBinding`]; the book keeps
//! the binding beside the artifact it was produced for, and nothing else.

use serde::{Deserialize, Serialize};

use crate::{Commitment, Identifier, ZERO};

/// The kind of subject a credential describes. Mirrors the vocabulary of the
/// qualification layers Aethel connects to; adapters translate by name.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    Person,
    LegalEntity,
    Device,
    Service,
    AutonomousAgent,
}

/// One qualification a series policy can demand: a namespace such as
/// `jp.kyb` and the digest of the exact predicate, schema and accepted value.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Qualification {
    pub namespace: String,
    pub predicate_digest: Commitment,
}

impl Qualification {
    pub fn is_well_formed(&self) -> bool {
        !self.namespace.is_empty()
            && self.namespace.len() <= 128
            && !self.namespace.chars().any(char::is_control)
            && self.predicate_digest != ZERO
    }
}

/// What the book asks a qualification port to verify for one provider
/// artifact on one anonymous line. `request_id` is the line scope;
/// `artifact_digest` and `challenge_nonce` bind the presentation to exactly one
/// credit decision or guarantee so a transcript cannot be moved elsewhere.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QualificationRequest {
    pub request_id: Identifier,
    /// The provider vouching for the credential issuer (capability
    /// `CredentialIssuer`). The port decides which issuer keys that means.
    pub issuer_provider_id: Identifier,
    pub subject_kind: SubjectKind,
    pub policy_digest: Commitment,
    pub required_qualifications: Vec<Qualification>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_issuer_namespace_digest: Option<Commitment>,
    pub audience_digest: Commitment,
    pub action_digest: Commitment,
    pub artifact_digest: Commitment,
    pub challenge_nonce: Identifier,
    pub valid_until: u64,
}

/// The record the book stores for an anonymous line. It is produced only by a
/// qualification port; the book never constructs one from unverified input.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubjectBinding {
    pub request_id: Identifier,
    pub issuer_provider_id: Identifier,
    pub issuer_key_epoch: u64,
    pub issuer_namespace_digest: Commitment,
    pub subject_kind: SubjectKind,
    pub subject_commitment: Commitment,
    pub scope_digest: Commitment,
    pub policy_digest: Commitment,
    /// One per subject and scope: the same subject cannot open a second line
    /// under another pseudonym.
    pub subject_nullifier: Identifier,
    /// Digest of the transcript that produced this binding. Each transcript
    /// is accepted once.
    pub proof_digest: Commitment,
    pub subject_line_id: Commitment,
    pub valid_until: u64,
}

impl SubjectBinding {
    /// Shape check. Content is the port's responsibility; this only refuses
    /// records that could not have come from a verification.
    pub fn is_well_formed(&self) -> bool {
        ![
            self.request_id,
            self.issuer_provider_id,
            self.issuer_namespace_digest,
            self.subject_commitment,
            self.scope_digest,
            self.policy_digest,
            self.subject_nullifier,
            self.proof_digest,
            self.subject_line_id,
        ]
        .contains(&ZERO)
            && self.scope_digest == self.request_id
            && self.issuer_key_epoch != 0
            && self.valid_until != 0
    }

    /// Credit and guarantee may use fresh transcripts, and the issuer may have
    /// rotated its key or re-issued the credential in between, but they must
    /// bind to the same issuer, scope, policy and scope nullifier.
    pub fn same_subject_line(&self, other: &Self) -> bool {
        self.request_id == other.request_id
            && self.issuer_provider_id == other.issuer_provider_id
            && self.issuer_namespace_digest == other.issuer_namespace_digest
            && self.subject_kind == other.subject_kind
            && self.scope_digest == other.scope_digest
            && self.policy_digest == other.policy_digest
            && self.subject_nullifier == other.subject_nullifier
            && self.subject_line_id == other.subject_line_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> SubjectBinding {
        SubjectBinding {
            request_id: [1; 32],
            issuer_provider_id: [2; 32],
            issuer_key_epoch: 1,
            issuer_namespace_digest: [3; 32],
            subject_kind: SubjectKind::LegalEntity,
            subject_commitment: [4; 32],
            scope_digest: [1; 32],
            policy_digest: [5; 32],
            subject_nullifier: [6; 32],
            proof_digest: [7; 32],
            subject_line_id: [8; 32],
            valid_until: 100,
        }
    }

    #[test]
    fn a_binding_is_scoped_to_its_request() {
        assert!(binding().is_well_formed());
        let mut moved = binding();
        moved.scope_digest = [9; 32];
        assert!(!moved.is_well_formed());
        let mut fresh = binding();
        fresh.proof_digest = [10; 32];
        fresh.issuer_key_epoch = 2;
        assert!(binding().same_subject_line(&fresh));
        fresh.subject_nullifier = [11; 32];
        assert!(!binding().same_subject_line(&fresh));
    }

    #[test]
    fn qualifications_are_bounded() {
        assert!(Qualification {
            namespace: "jp.kyb".into(),
            predicate_digest: [1; 32]
        }
        .is_well_formed());
        assert!(!Qualification {
            namespace: String::new(),
            predicate_digest: [1; 32]
        }
        .is_well_formed());
    }
}
