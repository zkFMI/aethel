use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_provider_sdk::{ProviderError, ProviderRegistry};

use crate::{
    digest, id_key,
    ports::{
        evidence_names_rail, ClaimContext, FundingBackingContext, GuaranteeBackingContext,
        IssuanceContext, QualificationPort, ReleaseContext, SettlementRail,
    },
    signed_time_has_arrived, ConfidentialArtifact, ConfidentialSubjectBinding, CreditDecision,
    DefaultAttestation, FundingQuote, GuaranteeClaim, GuaranteeCommitment, GuaranteeRelease,
    GuaranteeStatus, Identifier, ProviderCapability, ProviderDefinition, ProviderStatus,
    QualificationRequest, ReceivableIssuance, ReceivableSeries, ReceivableStatus, RegisterProvider,
    RegisterSeries, RegisterStream, RetiredProviderKey, RotateProviderKey, SetProviderStatus,
    StreamState, StreamTransition, ZERO,
};

const BOOK_DOMAIN: &[u8] = b"AETHEL:BOOK:v2";
const PRESENTATION_USE_DOMAIN: &[u8] = b"AETHEL:PRESENTATION-USE:v1";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisteredStream {
    pub attestor_provider_id: Identifier,
    pub state: StreamState,
}

/// Canonical Aethel protocol state.  Asset title and money remain at the
/// settlement rail; this book stores only streaming-receivable semantics,
/// rail references and digests.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AethelBook {
    pub providers: BTreeMap<String, ProviderDefinition>,
    pub streams: BTreeMap<String, RegisteredStream>,
    pub series: BTreeMap<String, ReceivableSeries>,
    /// Who stands behind each anonymous line, as the qualification port
    /// reported it. Keyed by the line's request id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub confidential_subjects: BTreeMap<String, ConfidentialSubjectBinding>,
    pub credit_decisions: BTreeMap<String, CreditDecision>,
    pub guarantees: BTreeMap<String, GuaranteeCommitment>,
    pub funding_quotes: BTreeMap<String, FundingQuote>,
    pub issuances: BTreeMap<String, ReceivableIssuance>,
    pub default_attestations: BTreeMap<String, DefaultAttestation>,
    pub guarantee_claims: BTreeMap<String, GuaranteeClaim>,
    /// Guarantor-signed withdrawals of unbound guarantees, keyed by guarantee.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guarantee_releases: BTreeMap<String, GuaranteeRelease>,
    pub used_operations: BTreeSet<String>,
    pub used_provider_nonces: BTreeSet<String>,
    pub used_allocation_nullifiers: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub used_subject_nullifiers: BTreeSet<String>,
    /// Every (line, artifact) pair a presentation was accepted for. A second
    /// presentation for the same artifact on the same line is a replay,
    /// whichever port produced it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub used_presentations: BTreeSet<String>,
}

mod ops;
mod validate;

fn provider_nonce_key(provider_id: &Identifier, nonce: &Identifier) -> String {
    format!("{}:{}", id_key(provider_id), id_key(nonce))
}

fn valid_hex_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[allow(clippy::too_many_arguments)]
fn same_request_state(
    left_request: Identifier,
    left_series: Identifier,
    left_version: u64,
    left_root: [u8; 32],
    right_request: Identifier,
    right_series: Identifier,
    right_version: u64,
    right_root: [u8; 32],
) -> bool {
    left_request == right_request
        && left_series == right_series
        && left_version == right_version
        && left_root == right_root
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum AethelError {
    #[error("Aethel state encoding failed")]
    Encoding,
    #[error("Aethel state is invalid")]
    InvalidState,
    #[error("provider definition is invalid")]
    InvalidProvider,
    #[error("provider key is invalid")]
    InvalidProviderKey,
    #[error("provider signature is invalid")]
    InvalidSignature,
    #[error("guarantee-capable provider names no guarantee authority at a rail")]
    MissingGuaranteeAuthority,
    #[error("provider is unknown")]
    UnknownProvider,
    #[error("provider is already registered")]
    DuplicateProvider,
    #[error("provider lacks the required active capability")]
    MissingProviderCapability,
    #[error("provider is revoked")]
    ProviderRevoked,
    #[error("provider control sequence is stale")]
    StaleSequence,
    #[error("artifact is outside its validity window")]
    OutsideValidityWindow,
    #[error("stream state is invalid")]
    InvalidStream,
    #[error("stream is unknown")]
    UnknownStream,
    #[error("stream is already registered")]
    DuplicateStream,
    #[error("stream transition is invalid")]
    InvalidStreamTransition,
    #[error("stream is not eligible for a new receivable")]
    StreamUnavailable,
    #[error("stream state is stale")]
    StaleStreamState,
    #[error("receivable series is invalid")]
    InvalidSeries,
    #[error("receivable series is unknown")]
    UnknownSeries,
    #[error("receivable series already exists")]
    DuplicateSeries,
    #[error("receivable series is unavailable")]
    SeriesUnavailable,
    #[error("credit decision is invalid")]
    InvalidCreditDecision,
    #[error("confidential credit or guarantee subject binding is invalid")]
    InvalidConfidentialSubject,
    #[error("confidential subject proof is required by the receivable series")]
    MissingConfidentialSubject,
    #[error("confidential subject binding does not match the provider artifact")]
    MismatchedConfidentialSubject,
    #[error("the qualification port refused the presentation: {0}")]
    Qualification(String),
    #[error("the settlement rail refused the backing or witness: {0}")]
    Rail(String),
    #[error("credit decision is unknown")]
    UnknownCreditDecision,
    #[error("guarantee commitment is invalid")]
    InvalidGuarantee,
    #[error("guarantee commitment is unknown")]
    UnknownGuarantee,
    #[error("guarantee commitment is unavailable")]
    GuaranteeUnavailable,
    #[error("guarantee release is invalid")]
    InvalidGuaranteeRelease,
    #[error("funding quote is invalid")]
    InvalidFundingQuote,
    #[error("funding quote is unknown")]
    UnknownFundingQuote,
    #[error("receivable issuance is invalid")]
    InvalidIssuance,
    #[error("receivable issuance or allocation was already used")]
    DuplicateIssuance,
    #[error("receivable issuance is unknown")]
    UnknownIssuance,
    #[error("required credit, guarantee, or funding artifact is missing")]
    MissingRequiredArtifact,
    #[error("provider artifacts do not describe the same request and stream state")]
    MismatchedArtifact,
    #[error("default attestation is invalid")]
    InvalidDefaultAttestation,
    #[error("default attestation is unknown")]
    UnknownDefaultAttestation,
    #[error("guarantee claim is invalid")]
    InvalidGuaranteeClaim,
    #[error("guarantee claim violates loss_layer seniority (junior tranche still bound)")]
    SeniorityViolation,
    #[error("operation, nonce, or nullifier was already used")]
    Replay,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

impl From<ProviderError> for AethelError {
    fn from(error: ProviderError) -> Self {
        match error {
            ProviderError::Encoding => Self::Encoding,
            ProviderError::InvalidProvider => Self::InvalidProvider,
            ProviderError::InvalidProviderKey => Self::InvalidProviderKey,
            ProviderError::InvalidSignature => Self::InvalidSignature,
            ProviderError::MissingGuaranteeAuthority => Self::MissingGuaranteeAuthority,
            ProviderError::UnknownProvider => Self::UnknownProvider,
            ProviderError::MissingProviderCapability => Self::MissingProviderCapability,
            ProviderError::InvalidStream => Self::InvalidStream,
            ProviderError::InvalidStreamTransition => Self::InvalidStreamTransition,
            ProviderError::StreamUnavailable => Self::StreamUnavailable,
            ProviderError::InvalidCreditDecision => Self::InvalidCreditDecision,
            ProviderError::InvalidGuarantee => Self::InvalidGuarantee,
            ProviderError::InvalidGuaranteeRelease => Self::InvalidGuaranteeRelease,
            ProviderError::InvalidFundingQuote => Self::InvalidFundingQuote,
            ProviderError::InvalidDefaultAttestation => Self::InvalidDefaultAttestation,
            ProviderError::InvalidGuaranteeBacking => Self::InvalidGuarantee,
            ProviderError::InvalidFundingBacking => Self::InvalidFundingQuote,
            ProviderError::InvalidSettlementEvidence => Self::InvalidIssuance,
            ProviderError::ArithmeticOverflow => Self::ArithmeticOverflow,
        }
    }
}

/// The book is the authoritative provider registry of its deployment, so any
/// verifier built on the provider SDK (a servicing book, a host adapter) can
/// check artifacts against exactly the providers Aethel has admitted.
impl ProviderRegistry for AethelBook {
    fn provider(&self, provider_id: &Identifier) -> Option<&ProviderDefinition> {
        self.providers.get(&id_key(provider_id))
    }
}
