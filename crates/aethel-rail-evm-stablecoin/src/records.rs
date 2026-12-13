//! Operator, hold, reservation, reconciliation, and snapshot records for
//! [`crate::EvmStablecoinRail`].

use std::collections::{BTreeMap, BTreeSet};

use aethel_types::{
    digest, valid_time, valid_window, Commitment, Identifier, RailId, SettlementEvidence, ZERO,
};
use deccp_evm_settlement::{StablecoinAssetSpec, StablecoinSettlementPlan};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zkfmi_crypto::{
    hybrid::signature::{HybridSignature, HybridSigner},
    key::{KeyPurpose, KeyRecord},
    suite::{Suite, SuiteId},
};

const OPERATOR_DOMAIN: &[u8] = b"AETHEL:RAIL:EVM-STABLECOIN:OPERATOR:v1";
const HOLD_DOMAIN: &[u8] = b"AETHEL:RAIL:EVM-STABLECOIN:HOLD:v1";
const RESERVATION_DOMAIN: &[u8] = b"AETHEL:RAIL:EVM-STABLECOIN:RESERVATION:v1";
const ACTION_DOMAIN: &[u8] = b"AETHEL:RAIL:EVM-STABLECOIN:ACTION:v1";

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum EvmRailError {
    #[error("invalid EVM stablecoin asset specification")]
    InvalidSpec,
    #[error("record encoding failed")]
    Encoding,
    #[error("operator record is invalid")]
    InvalidOperator,
    #[error("operator is unknown or inactive")]
    UnknownOperator,
    #[error("hybrid PQ operator signature is invalid")]
    InvalidSignature,
    #[error("rail record or persisted snapshot is invalid")]
    InvalidRecord,
    #[error("operation was already applied")]
    Replay,
    #[error("hold is unknown")]
    UnknownHold,
    #[error("hold is not in the required state")]
    HoldUnavailable,
    #[error("reservation is unknown")]
    UnknownReservation,
    #[error("reservation is not in the required state")]
    ReservationUnavailable,
    #[error("settlement references another rail")]
    ForeignRail,
    #[error("backing is unavailable or mismatched")]
    BackingUnavailable,
    #[error("settlement witness does not match Aethel context")]
    Mismatch,
    #[error("settlement is unknown or already reconciled with AethelBook")]
    InvalidReconciliation,
    #[error("on-chain EVM finality verification failed: {0}")]
    EvmVerification(String),
}

impl From<aethel_types::EncodingError> for EvmRailError {
    fn from(_: aethel_types::EncodingError) -> Self {
        Self::Encoding
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorStatus {
    Active,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqOperator {
    pub operator_id: Identifier,
    pub key: KeyRecord,
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: OperatorStatus,
}

impl PqOperator {
    pub fn validate(&self) -> Result<(), EvmRailError> {
        if self.operator_id == ZERO
            || !valid_window(self.valid_from, self.valid_until)
            || self.key.suite != Suite::new(SuiteId::Ed25519MlDsa65)
            || self.key.purpose != KeyPurpose::Attestation
            || self.key.validate().is_err()
        {
            return Err(EvmRailError::InvalidOperator);
        }
        Ok(())
    }

    pub(crate) fn active_at(&self, now: u64) -> bool {
        self.status == OperatorStatus::Active
            && self.valid_from <= now
            && now <= self.valid_until
            && self.key.valid_at(now).is_ok()
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterPqOperator {
    pub operation_id: Identifier,
    pub operator: PqOperator,
}

impl RegisterPqOperator {
    pub fn statement(&self) -> Result<Commitment, EvmRailError> {
        if self.operation_id == ZERO || self.operator.status != OperatorStatus::Active {
            return Err(EvmRailError::InvalidRecord);
        }
        self.operator.validate()?;
        Ok(digest(OPERATOR_DOMAIN, self)?)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldStatus {
    Active,
    Released,
    Consumed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HoldRecord {
    pub facility_id: Identifier,
    pub hold_id: Identifier,
    pub authority_id: Identifier,
    pub asset_id: Identifier,
    pub coverage_commitment: Commitment,
    pub expires_at: u64,
    pub status: HoldStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_digest: Option<Commitment>,
}

impl HoldRecord {
    fn validate_new(&self, expected_asset_id: &Identifier) -> Result<(), EvmRailError> {
        if [
            self.facility_id,
            self.hold_id,
            self.authority_id,
            self.asset_id,
            self.coverage_commitment,
        ]
        .contains(&ZERO)
            || &self.asset_id != expected_asset_id
            || !valid_time(self.expires_at)
            || self.status != HoldStatus::Active
            || self.settlement_digest.is_some()
        {
            return Err(EvmRailError::InvalidRecord);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Active,
    Settled,
    Cancelled,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReservationRecord {
    pub reservation_id: Identifier,
    pub asset_id: Identifier,
    pub amount_commitment: Commitment,
    pub expires_at: u64,
    pub status: ReservationStatus,
}

impl ReservationRecord {
    fn validate_new(&self, expected_asset_id: &Identifier) -> Result<(), EvmRailError> {
        if [self.reservation_id, self.asset_id, self.amount_commitment].contains(&ZERO)
            || &self.asset_id != expected_asset_id
            || !valid_time(self.expires_at)
            || self.status != ReservationStatus::Active
        {
            return Err(EvmRailError::InvalidRecord);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordHold {
    pub operation_id: Identifier,
    pub operator_id: Identifier,
    pub hold: HoldRecord,
    pub signature: HybridSignature,
}

impl RecordHold {
    pub fn statement(&self, expected_asset_id: &Identifier) -> Result<Commitment, EvmRailError> {
        if [self.operation_id, self.operator_id].contains(&ZERO) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.hold.validate_new(expected_asset_id)?;
        let mut unsigned = self.clone();
        unsigned.signature = empty_sig();
        Ok(digest(HOLD_DOMAIN, &unsigned)?)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordReservation {
    pub operation_id: Identifier,
    pub operator_id: Identifier,
    pub reservation: ReservationRecord,
    pub signature: HybridSignature,
}

impl RecordReservation {
    pub fn statement(&self, expected_asset_id: &Identifier) -> Result<Commitment, EvmRailError> {
        if [self.operation_id, self.operator_id].contains(&ZERO) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.reservation.validate_new(expected_asset_id)?;
        let mut unsigned = self.clone();
        unsigned.signature = empty_sig();
        Ok(digest(RESERVATION_DOMAIN, &unsigned)?)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum EvmSettledAction {
    Issue {
        issuance_id: Identifier,
        request_id: Identifier,
        series_id: Identifier,
        receivable_reference: Identifier,
        face_value_commitment: Commitment,
        owner_commitment: Commitment,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reservation_id: Option<Identifier>,
    },
    Release {
        guarantee_id: Identifier,
        hold_id: Identifier,
    },
    Claim {
        claim_id: Identifier,
        issuance_id: Identifier,
        hold_id: Identifier,
        amount_commitment: Commitment,
        recipient_commitment: Commitment,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmActionAttestation {
    pub attestation_id: Identifier,
    pub operator_id: Identifier,
    pub rail_id: RailId,
    pub instruction_digest: Commitment,
    pub evm_receipt_digest: Commitment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_digest: Option<Commitment>,
    pub action: EvmSettledAction,
    pub settled_at: u64,
    pub signature: HybridSignature,
}

impl EvmActionAttestation {
    pub fn statement(&self) -> Result<Commitment, EvmRailError> {
        if [
            self.attestation_id,
            self.operator_id,
            self.rail_id,
            self.instruction_digest,
        ]
        .contains(&ZERO)
            || !valid_time(self.settled_at)
        {
            return Err(EvmRailError::InvalidRecord);
        }
        let well_formed = match &self.action {
            EvmSettledAction::Issue {
                issuance_id,
                request_id,
                series_id,
                receivable_reference,
                face_value_commitment,
                owner_commitment,
                reservation_id,
            } => {
                ![
                    *issuance_id,
                    *request_id,
                    *series_id,
                    *receivable_reference,
                    *face_value_commitment,
                    *owner_commitment,
                    self.evm_receipt_digest,
                ]
                .contains(&ZERO)
                    && *reservation_id != Some(ZERO)
                    && self.proof_digest.is_some_and(|p| p != ZERO)
            }
            EvmSettledAction::Release {
                guarantee_id,
                hold_id,
            } => {
                ![*guarantee_id, *hold_id].contains(&ZERO)
                    && self.evm_receipt_digest == ZERO
                    && self.proof_digest.is_none()
            }
            EvmSettledAction::Claim {
                claim_id,
                issuance_id,
                hold_id,
                amount_commitment,
                recipient_commitment,
            } => {
                ![
                    *claim_id,
                    *issuance_id,
                    *hold_id,
                    *amount_commitment,
                    *recipient_commitment,
                    self.evm_receipt_digest,
                ]
                .contains(&ZERO)
                    && self.proof_digest.is_some_and(|p| p != ZERO)
            }
        };
        if !well_formed {
            return Err(EvmRailError::InvalidRecord);
        }
        let mut unsigned = self.clone();
        unsigned.signature = empty_sig();
        Ok(digest(ACTION_DOMAIN, &unsigned)?)
    }

    pub fn evidence(&self) -> Result<SettlementEvidence, EvmRailError> {
        let settlement_digest = match self.action {
            EvmSettledAction::Release { .. } => self.statement()?,
            EvmSettledAction::Issue { .. } | EvmSettledAction::Claim { .. } => {
                self.evm_receipt_digest
            }
        };
        Ok(SettlementEvidence {
            rail_id: self.rail_id,
            instruction_digest: self.instruction_digest,
            settlement_digest,
            proof_digest: self.proof_digest,
        })
    }
}

/// Persisted cryptographic summary of an already-finalized EVM transaction
/// verified by [`crate::EvmStablecoinRail::apply_onchain_settlement`].
///
/// Reused during `verify_issuance` / `verify_claim` and crash-recovery replay so
/// a single workflow never repeats redundant RPC quorum passes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VerifiedOnChainProof {
    pub plan_digest: Commitment,
    pub pqc_conservation_digest: Commitment,
    pub receipt_digest: Commitment,
    pub tx_hash: [u8; 32],
    pub block_number: u64,
    pub block_hash: [u8; 32],
    pub included_at: u64,
    pub finalized_at: u64,
}

/// Distributed crash-recovery reconciliation status between finalized EVM
/// settlement, rail state, and `AethelBook`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum SettlementSyncStatus {
    /// Applied to the rail (and finalized on EVM for on-chain actions), awaiting
    /// corresponding `AethelBook` commit & reconciliation confirmation.
    AppliedToRailPendingBook,
    /// Confirmed committed in `AethelBook` at `book_root`.
    ReconciledWithBook {
        book_root: Commitment,
        reconciled_at: u64,
    },
}

/// Serializable persistent state of [`crate::EvmStablecoinRail`], cleanly
/// separated from runtime dependencies (`AuthoritySet`, `EvmFinalityVerifier`).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvmStablecoinRailSnapshot {
    pub spec: StablecoinAssetSpec,
    pub rail_id: RailId,
    pub asset_id: Identifier,
    pub operators: BTreeMap<String, PqOperator>,
    pub holds: BTreeMap<String, HoldRecord>,
    pub reservations: BTreeMap<String, ReservationRecord>,
    pub applied_actions: BTreeMap<String, EvmActionAttestation>,
    pub verified_proofs: BTreeMap<String, VerifiedOnChainProof>,
    pub sync_status: BTreeMap<String, SettlementSyncStatus>,
    pub used_operations: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub enum EvmStablecoinWitness {
    OnChain {
        plan: Box<StablecoinSettlementPlan>,
        tx_hash: [u8; 32],
        attestation: EvmActionAttestation,
    },
    Release(EvmActionAttestation),
}

pub(crate) fn empty_sig() -> HybridSignature {
    HybridSignature {
        classical: Vec::new(),
        pq: Vec::new(),
    }
}

/// Hybrid PQ (`Ed25519+ML-DSA-65`) signing helpers for rail operators.
pub mod sign {
    use super::*;

    pub fn hold(
        request: &mut RecordHold,
        expected_asset_id: &Identifier,
        signer: &HybridSigner,
    ) -> Result<(), EvmRailError> {
        let statement = request.statement(expected_asset_id)?;
        request.signature = signer
            .sign_hybrid(KeyPurpose::Attestation, &statement)
            .map_err(|_| EvmRailError::InvalidSignature)?;
        Ok(())
    }

    pub fn reservation(
        request: &mut RecordReservation,
        expected_asset_id: &Identifier,
        signer: &HybridSigner,
    ) -> Result<(), EvmRailError> {
        let statement = request.statement(expected_asset_id)?;
        request.signature = signer
            .sign_hybrid(KeyPurpose::Attestation, &statement)
            .map_err(|_| EvmRailError::InvalidSignature)?;
        Ok(())
    }

    pub fn action(
        attestation: &mut EvmActionAttestation,
        signer: &HybridSigner,
    ) -> Result<(), EvmRailError> {
        let statement = attestation.statement()?;
        attestation.signature = signer
            .sign_hybrid(KeyPurpose::Attestation, &statement)
            .map_err(|_| EvmRailError::InvalidSignature)?;
        Ok(())
    }
}
