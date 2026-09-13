//! What the book asks a qualification port about an anonymous line.
//!
//! Aethel keeps only what a receivable line needs: which provider vouches for
//! the credential issuer, which provider artifact a presentation is bound to,
//! and the binding the port returns, stored beside that artifact. Issuer
//! trust, key epochs, credential signatures, qualifications, revocation and
//! the presentation itself belong to the port.

use sha2::{Digest, Sha256};

use aethel_types::{QualificationRequest, SubjectBinding};

use crate::{
    AethelError, Commitment, CreditDecision, GuaranteeCommitment, Identifier, ReceivableSeries,
};

const CREDIT_DECISION_ACTION_DOMAIN: &[u8] = b"AETHEL:SUBJECT-ACTION:CREDIT-DECISION:v1";
const GUARANTEE_ACTION_DOMAIN: &[u8] = b"AETHEL:SUBJECT-ACTION:GUARANTEE:v1";

/// The record Aethel stores for an anonymous line. It is produced only by a
/// qualification port; Aethel never constructs one from unverified input.
pub type ConfidentialSubjectBinding = SubjectBinding;

/// The provider artifact a subject presentation is bound to. The holder
/// proves against the exact unsigned artifact, so a transcript cannot be moved
/// to another decision, another guarantee, or another line.
#[derive(Clone, Copy, Debug)]
pub enum ConfidentialArtifact<'a> {
    CreditDecision(&'a CreditDecision),
    Guarantee(&'a GuaranteeCommitment),
}

impl ConfidentialArtifact<'_> {
    pub fn request_id(&self) -> Identifier {
        match self {
            Self::CreditDecision(decision) => decision.request_id,
            Self::Guarantee(guarantee) => guarantee.request_id,
        }
    }

    pub fn series_id(&self) -> Identifier {
        match self {
            Self::CreditDecision(decision) => decision.series_id,
            Self::Guarantee(guarantee) => guarantee.series_id,
        }
    }

    pub fn nonce(&self) -> Identifier {
        match self {
            Self::CreditDecision(decision) => decision.nonce,
            Self::Guarantee(guarantee) => guarantee.nonce,
        }
    }

    pub fn valid_until(&self) -> u64 {
        match self {
            Self::CreditDecision(decision) => decision.valid_until,
            Self::Guarantee(guarantee) => guarantee.valid_until,
        }
    }

    pub fn statement(&self) -> Result<Commitment, AethelError> {
        Ok(match self {
            Self::CreditDecision(decision) => decision.statement()?,
            Self::Guarantee(guarantee) => guarantee.statement()?,
        })
    }

    pub fn action_digest(&self) -> Commitment {
        let domain = match self {
            Self::CreditDecision(_) => CREDIT_DECISION_ACTION_DOMAIN,
            Self::Guarantee(_) => GUARANTEE_ACTION_DOMAIN,
        };
        Sha256::digest(domain).into()
    }

    /// Exact request a holder must present against for this artifact on this
    /// series, vouched for by `issuer_provider_id`. The scope is the anonymous
    /// line (`request_id`); the audience is the Aethel domain of the series.
    pub fn qualification_request(
        &self,
        series: &ReceivableSeries,
        issuer_provider_id: Identifier,
    ) -> Result<QualificationRequest, AethelError> {
        if series.series_id != self.series_id() {
            return Err(AethelError::MismatchedArtifact);
        }
        Ok(QualificationRequest {
            request_id: self.request_id(),
            issuer_provider_id,
            subject_kind: series.policy.subject_kind,
            policy_digest: series.policy.eligibility_policy_digest,
            required_qualifications: series.policy.required_qualifications.clone(),
            accepted_issuer_namespace_digest: series.policy.accepted_issuer_namespace_digest,
            audience_digest: series.aethel_domain_id,
            action_digest: self.action_digest(),
            artifact_digest: self.statement()?,
            challenge_nonce: self.nonce(),
            valid_until: self.valid_until(),
        })
    }
}
