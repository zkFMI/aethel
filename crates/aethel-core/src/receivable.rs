use serde::{Deserialize, Serialize};

use aethel_types::{Qualification, SettlementEvidence, SubjectKind};

use crate::{digest, valid_window, AethelError, Commitment, Identifier, MAX_UNIX_TIME, ZERO};

const SERIES_DOMAIN: &[u8] = b"AETHEL:RECEIVABLE-SERIES:v2";
const ISSUANCE_DOMAIN: &[u8] = b"AETHEL:RECEIVABLE-ISSUANCE:v2";
const GUARANTEE_CLAIM_DOMAIN: &[u8] = b"AETHEL:GUARANTEE-CLAIM:v2";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceivableStatus {
    Active,
    Suspended,
    Closed,
}

/// Deterministic admission rules for one receivable series.
///
/// The rules say which artifacts are mandatory and which streams qualify.
/// Private thresholds such as minimum coverage, concentration, and
/// advance-rate limits stay in `eligibility_policy_digest`; the rail that
/// settles an issuance binds that policy into its witness, and policy-specific
/// predicates need their registered verifier rather than being inferred from
/// the digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SeriesPolicy {
    pub requires_credit_decision: bool,
    pub requires_guarantee: bool,
    pub requires_funding_reservation: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_confidential_subject: bool,
    /// Subject kind an anonymous line must be credentialed as. A receivable
    /// line is a legal entity unless the series says otherwise.
    #[serde(default = "legal_entity", skip_serializing_if = "is_legal_entity")]
    pub subject_kind: SubjectKind,
    /// Qualifications the holder must prove for every credit decision and
    /// guarantee on the line. Empty means credential possession alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_qualifications: Vec<Qualification>,
    /// When set, only credential issuers registered under this namespace
    /// digest may credential the line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_issuer_namespace_digest: Option<Commitment>,
    /// When set, only streams of this kind (see `StreamState::kind_digest`)
    /// may be financed under the series.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_stream_kind: Option<Commitment>,
    pub allow_secondary_transfer: bool,
    pub eligibility_policy_digest: Commitment,
    pub claim_policy_digest: Commitment,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn legal_entity() -> SubjectKind {
    SubjectKind::LegalEntity
}

fn is_legal_entity(kind: &SubjectKind) -> bool {
    *kind == SubjectKind::LegalEntity
}

impl SeriesPolicy {
    fn validate(&self) -> Result<(), AethelError> {
        if self.eligibility_policy_digest == ZERO
            || self.claim_policy_digest == ZERO
            || self.accepted_issuer_namespace_digest == Some(ZERO)
            || self.accepted_stream_kind == Some(ZERO)
            || self.required_qualifications.len() > 256
            || (self.requires_confidential_subject
                && !self.requires_credit_decision
                && !self.requires_guarantee)
        {
            return Err(AethelError::InvalidSeries);
        }
        let mut seen = std::collections::BTreeSet::new();
        for qualification in &self.required_qualifications {
            if !qualification.is_well_formed() || !seen.insert(qualification) {
                return Err(AethelError::InvalidSeries);
            }
        }
        Ok(())
    }

    /// `true` when a stream of `kind_digest` may be financed under this policy.
    pub fn admits_stream_kind(&self, kind_digest: &Commitment) -> bool {
        self.accepted_stream_kind
            .is_none_or(|accepted| accepted == *kind_digest)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceivableSeries {
    pub series_id: Identifier,
    pub aethel_domain_id: Identifier,
    pub stream_id: Identifier,
    pub receivable_asset_id: Identifier,
    pub issuer_participant_id: Identifier,
    pub policy: SeriesPolicy,
    pub valid_from: u64,
    pub maturity: u64,
    pub sequence: u64,
    pub status: ReceivableStatus,
}

impl ReceivableSeries {
    pub fn validate_initial(&self) -> Result<(), AethelError> {
        if [
            self.series_id,
            self.aethel_domain_id,
            self.stream_id,
            self.receivable_asset_id,
            self.issuer_participant_id,
        ]
        .contains(&ZERO)
            || !valid_window(self.valid_from, self.maturity)
            || self.sequence != 0
            || self.status != ReceivableStatus::Active
        {
            return Err(AethelError::InvalidSeries);
        }
        self.policy.validate()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterSeries {
    pub operation_id: Identifier,
    pub series: ReceivableSeries,
}

impl RegisterSeries {
    pub fn statement(&self) -> Result<Commitment, AethelError> {
        if self.operation_id == ZERO {
            return Err(AethelError::InvalidSeries);
        }
        self.series.validate_initial()?;
        digest(SERIES_DOMAIN, self)
    }
}

/// One issued receivable unit, bound to the rail that settled it.
///
/// `receivable_reference` is the rail's reference for the unit (a DeFMI note,
/// a registry entry); `evidence` is the rail's settlement of the issuance.
/// The rail port verifies, before the book moves, that its witness relates the
/// committed face value, the post-issuance pledged amount, the selected
/// decision, guarantee and funding artifacts, and the reference to the same
/// request and current stream state.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceivableIssuance {
    pub operation_id: Identifier,
    pub issuance_id: Identifier,
    pub request_id: Identifier,
    pub series_id: Identifier,
    pub receivable_reference: Identifier,
    pub owner_commitment: Commitment,
    pub face_value_commitment: Commitment,
    pub before_stream_state_version: u64,
    pub before_stream_state_root: Commitment,
    pub after_pledged_commitment: Commitment,
    pub allocation_nullifier: Identifier,
    pub credit_decision_id: Option<Identifier>,
    pub guarantee_id: Option<Identifier>,
    pub funding_quote_id: Option<Identifier>,
    pub evidence: SettlementEvidence,
    pub issued_at: u64,
}

impl ReceivableIssuance {
    pub fn statement(&self) -> Result<Commitment, AethelError> {
        if [
            self.operation_id,
            self.issuance_id,
            self.request_id,
            self.series_id,
            self.receivable_reference,
            self.owner_commitment,
            self.face_value_commitment,
            self.before_stream_state_root,
            self.after_pledged_commitment,
            self.allocation_nullifier,
        ]
        .contains(&ZERO)
            || !self.evidence.is_well_formed()
            || self.credit_decision_id == Some(ZERO)
            || self.guarantee_id == Some(ZERO)
            || self.funding_quote_id == Some(ZERO)
            || self.before_stream_state_version == 0
            || self.issued_at == 0
            || self.issued_at > MAX_UNIX_TIME
        {
            return Err(AethelError::InvalidIssuance);
        }
        digest(ISSUANCE_DOMAIN, self)
    }
}

/// Records completion of a guarantee claim. The rail port verifies that
/// `evidence` is the settlement which consumed the backing hold for exactly
/// this issuance and default, paying the committed amount to the recovery
/// recipient, before the book marks the guarantee claimed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeClaim {
    pub operation_id: Identifier,
    pub claim_id: Identifier,
    pub guarantee_id: Identifier,
    pub issuance_id: Identifier,
    pub default_attestation_id: Identifier,
    pub claim_amount_commitment: Commitment,
    pub recovery_recipient_commitment: Commitment,
    pub evidence: SettlementEvidence,
    /// Request time. Consensus also checks the actual acceptance time against
    /// the live guarantee and the signed settlement instruction deadline.
    pub claimed_at: u64,
}

impl GuaranteeClaim {
    pub fn statement(&self) -> Result<Commitment, AethelError> {
        if [
            self.operation_id,
            self.claim_id,
            self.guarantee_id,
            self.issuance_id,
            self.default_attestation_id,
            self.claim_amount_commitment,
            self.recovery_recipient_commitment,
        ]
        .contains(&ZERO)
            || !self.evidence.is_well_formed()
            || self.claimed_at == 0
            || self.claimed_at > MAX_UNIX_TIME
        {
            return Err(AethelError::InvalidGuaranteeClaim);
        }
        digest(GUARANTEE_CLAIM_DOMAIN, self)
    }
}
