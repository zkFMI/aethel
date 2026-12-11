//! The attested settlement rail.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_core::{
    ClaimContext, FundingBackingContext, GuaranteeBackingContext, IssuanceContext, ReleaseContext,
    SettlementRail,
};
use aethel_types::{
    digest, id_key, is_verifying_key, signed_time_has_arrived, valid_time, valid_window,
    verify_key_signature, Commitment, Identifier, RailId, ZERO,
};

const RAIL_ID_DOMAIN: &[u8] = b"AETHEL:RAIL:ATTESTED:v1";
const OPERATOR_DOMAIN: &[u8] = b"AETHEL:RAIL:ATTESTED:OPERATOR:v1";
const HOLD_DOMAIN: &[u8] = b"AETHEL:RAIL:ATTESTED:HOLD:v1";
const RESERVATION_DOMAIN: &[u8] = b"AETHEL:RAIL:ATTESTED:RESERVATION:v1";
const SETTLEMENT_DOMAIN: &[u8] = b"AETHEL:RAIL:ATTESTED:SETTLEMENT:v1";

/// The rail id of one deployment: a digest of the deployment's own
/// identifier, so two operators of the same software never share a rail.
pub fn attested_rail_id(deployment_id: &Identifier) -> RailId {
    digest(RAIL_ID_DOMAIN, deployment_id).expect("a fixed-width identifier encodes")
}

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum RailError {
    #[error("rail record encoding failed")]
    Encoding,
    #[error("operator is invalid")]
    InvalidOperator,
    #[error("operator is unknown or inactive")]
    UnknownOperator,
    #[error("operator signature is invalid")]
    InvalidSignature,
    #[error("rail record is invalid")]
    InvalidRecord,
    #[error("rail operation was already applied")]
    Replay,
    #[error("hold is unknown")]
    UnknownHold,
    #[error("hold is not in the state the action needs")]
    HoldUnavailable,
    #[error("reservation is unknown")]
    UnknownReservation,
    #[error("reservation is not in the state the action needs")]
    ReservationUnavailable,
    #[error("attestation does not settle the artifact the book is recording")]
    Mismatch,
    #[error("attestation names another rail")]
    ForeignRail,
    #[error("backing is not live for the artifact")]
    BackingUnavailable,
}

impl From<aethel_types::EncodingError> for RailError {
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

/// A key the deployment trusts to attest what the rail did.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Operator {
    pub operator_id: Identifier,
    pub public_key: [u8; 32],
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: OperatorStatus,
}

impl Operator {
    pub fn validate(&self) -> Result<(), RailError> {
        if self.operator_id == ZERO
            || !is_verifying_key(&self.public_key)
            || !valid_window(self.valid_from, self.valid_until)
        {
            return Err(RailError::InvalidOperator);
        }
        Ok(())
    }

    fn active_at(&self, now: u64) -> bool {
        self.status == OperatorStatus::Active && self.valid_from <= now && now <= self.valid_until
    }
}

/// Admits an operator. The authority to do so is the host's (its
/// administrator, its quorum); the rail records the decision.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterOperator {
    pub operation_id: Identifier,
    pub operator: Operator,
}

impl RegisterOperator {
    pub fn statement(&self) -> Result<Commitment, RailError> {
        if self.operation_id == ZERO || self.operator.status != OperatorStatus::Active {
            return Err(RailError::InvalidRecord);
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

/// A reservation under a guarantee facility: the operator's word that
/// `coverage_commitment` of `asset_id` is set aside for the guarantor named by
/// `authority_id` until `expires_at`.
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
    fn validate_new(&self) -> Result<(), RailError> {
        if [
            self.facility_id,
            self.hold_id,
            self.authority_id,
            self.asset_id,
            self.coverage_commitment,
        ]
        .contains(&ZERO)
            || !valid_time(self.expires_at)
            || self.status != HoldStatus::Active
            || self.settlement_digest.is_some()
        {
            return Err(RailError::InvalidRecord);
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

/// A funding reservation: `amount_commitment` of `asset_id` set aside for an
/// advance until `expires_at`.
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
    fn validate_new(&self) -> Result<(), RailError> {
        if [self.reservation_id, self.asset_id, self.amount_commitment].contains(&ZERO)
            || !valid_time(self.expires_at)
            || self.status != ReservationStatus::Active
        {
            return Err(RailError::InvalidRecord);
        }
        Ok(())
    }
}

/// An operator records a live hold.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordHold {
    pub operation_id: Identifier,
    pub operator_id: Identifier,
    pub hold: HoldRecord,
    pub signature: Vec<u8>,
}

impl RecordHold {
    pub fn statement(&self) -> Result<Commitment, RailError> {
        if [self.operation_id, self.operator_id].contains(&ZERO) {
            return Err(RailError::InvalidRecord);
        }
        self.hold.validate_new()?;
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        Ok(digest(HOLD_DOMAIN, &unsigned)?)
    }
}

/// An operator records a live funding reservation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordReservation {
    pub operation_id: Identifier,
    pub operator_id: Identifier,
    pub reservation: ReservationRecord,
    pub signature: Vec<u8>,
}

impl RecordReservation {
    pub fn statement(&self) -> Result<Commitment, RailError> {
        if [self.operation_id, self.operator_id].contains(&ZERO) {
            return Err(RailError::InvalidRecord);
        }
        self.reservation.validate_new()?;
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        Ok(digest(RESERVATION_DOMAIN, &unsigned)?)
    }
}

/// What a settlement attestation says the rail did.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum SettledAction {
    /// The receivable unit was created for its owner against the advance or
    /// coverage, and the reservation (if any) was drawn.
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
    /// The hold behind a guarantee was released unused.
    Release {
        guarantee_id: Identifier,
        hold_id: Identifier,
    },
    /// The hold behind a guarantee was paid out to the recovery recipient
    /// for this issuance.
    Claim {
        claim_id: Identifier,
        issuance_id: Identifier,
        hold_id: Identifier,
        amount_commitment: Commitment,
        recipient_commitment: Commitment,
    },
}

/// The operator's signed record of one settlement. Its statement digest is
/// the `settlement_digest` the book stores; `instruction_digest` names the
/// order the operator executed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementAttestation {
    pub attestation_id: Identifier,
    pub operator_id: Identifier,
    pub rail_id: RailId,
    pub instruction_digest: Commitment,
    pub action: SettledAction,
    pub settled_at: u64,
    pub signature: Vec<u8>,
}

impl SettlementAttestation {
    pub fn statement(&self) -> Result<Commitment, RailError> {
        if [
            self.attestation_id,
            self.operator_id,
            self.rail_id,
            self.instruction_digest,
        ]
        .contains(&ZERO)
            || !valid_time(self.settled_at)
        {
            return Err(RailError::InvalidRecord);
        }
        let well_formed = match &self.action {
            SettledAction::Issue {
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
                ]
                .contains(&ZERO)
                    && *reservation_id != Some(ZERO)
            }
            SettledAction::Release {
                guarantee_id,
                hold_id,
            } => ![*guarantee_id, *hold_id].contains(&ZERO),
            SettledAction::Claim {
                claim_id,
                issuance_id,
                hold_id,
                amount_commitment,
                recipient_commitment,
            } => ![
                *claim_id,
                *issuance_id,
                *hold_id,
                *amount_commitment,
                *recipient_commitment,
            ]
            .contains(&ZERO),
        };
        if !well_formed {
            return Err(RailError::InvalidRecord);
        }
        let mut unsigned = self.clone();
        unsigned.signature.clear();
        Ok(digest(SETTLEMENT_DOMAIN, &unsigned)?)
    }

    /// The evidence the book stores for this attestation.
    pub fn evidence(&self) -> Result<aethel_types::SettlementEvidence, RailError> {
        Ok(aethel_types::SettlementEvidence {
            rail_id: self.rail_id,
            instruction_digest: self.instruction_digest,
            settlement_digest: self.statement()?,
            proof_digest: None,
        })
    }
}

/// The rail's state: trusted operators, live holds and reservations, and
/// the settlements applied so far.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedRail {
    rail_id: RailId,
    operators: BTreeMap<String, Operator>,
    holds: BTreeMap<String, HoldRecord>,
    reservations: BTreeMap<String, ReservationRecord>,
    /// Settlement digest → attestation, for every settlement applied.
    settlements: BTreeMap<String, SettlementAttestation>,
    used_operations: BTreeSet<String>,
}

impl AttestedRail {
    pub fn new(deployment_id: &Identifier) -> Self {
        Self {
            rail_id: attested_rail_id(deployment_id),
            operators: BTreeMap::new(),
            holds: BTreeMap::new(),
            reservations: BTreeMap::new(),
            settlements: BTreeMap::new(),
            used_operations: BTreeSet::new(),
        }
    }

    pub fn operators(&self) -> impl Iterator<Item = &Operator> {
        self.operators.values()
    }

    pub fn hold(&self, hold_id: &Identifier) -> Option<&HoldRecord> {
        self.holds.get(&id_key(hold_id))
    }

    pub fn reservation(&self, reservation_id: &Identifier) -> Option<&ReservationRecord> {
        self.reservations.get(&id_key(reservation_id))
    }

    pub fn settlement(&self, settlement_digest: &Commitment) -> Option<&SettlementAttestation> {
        self.settlements.get(&id_key(settlement_digest))
    }

    pub fn register_operator(
        &mut self,
        request: RegisterOperator,
    ) -> Result<Commitment, RailError> {
        let statement = request.statement()?;
        let key = id_key(&request.operator.operator_id);
        if self.operators.contains_key(&key) {
            return Err(RailError::InvalidOperator);
        }
        self.consume(&request.operation_id)?;
        self.operators.insert(key, request.operator);
        Ok(statement)
    }

    /// Revokes an operator: it attests nothing new; what it attested stays.
    pub fn revoke_operator(&mut self, operator_id: &Identifier) -> Result<(), RailError> {
        let operator = self
            .operators
            .get_mut(&id_key(operator_id))
            .ok_or(RailError::UnknownOperator)?;
        operator.status = OperatorStatus::Revoked;
        Ok(())
    }

    pub fn record_hold(&mut self, request: RecordHold, now: u64) -> Result<Commitment, RailError> {
        let statement = request.statement()?;
        self.verify_operator(&request.operator_id, &statement, &request.signature, now)?;
        let key = id_key(&request.hold.hold_id);
        if self.holds.contains_key(&key) {
            return Err(RailError::InvalidRecord);
        }
        self.consume(&request.operation_id)?;
        self.holds.insert(key, request.hold);
        Ok(statement)
    }

    pub fn record_reservation(
        &mut self,
        request: RecordReservation,
        now: u64,
    ) -> Result<Commitment, RailError> {
        let statement = request.statement()?;
        self.verify_operator(&request.operator_id, &statement, &request.signature, now)?;
        let key = id_key(&request.reservation.reservation_id);
        if self.reservations.contains_key(&key) {
            return Err(RailError::InvalidRecord);
        }
        self.consume(&request.operation_id)?;
        self.reservations.insert(key, request.reservation);
        Ok(statement)
    }

    /// Applies an operator's settlement to the rail: the hold or reservation
    /// it names moves to its final state and the settlement is recorded once.
    /// Call this before the book records the artifact the attestation settles.
    pub fn apply_settlement(
        &mut self,
        attestation: SettlementAttestation,
        now: u64,
    ) -> Result<Commitment, RailError> {
        let statement = attestation.statement()?;
        if attestation.rail_id != self.rail_id {
            return Err(RailError::ForeignRail);
        }
        if !signed_time_has_arrived(attestation.settled_at, now) {
            return Err(RailError::InvalidRecord);
        }
        self.verify_operator(
            &attestation.operator_id,
            &statement,
            &attestation.signature,
            now,
        )?;
        let key = id_key(&statement);
        if self.settlements.contains_key(&key) {
            return Err(RailError::Replay);
        }
        self.consume(&attestation.attestation_id)?;
        match &attestation.action {
            SettledAction::Issue {
                reservation_id: Some(reservation_id),
                ..
            } => {
                let reservation = self
                    .reservations
                    .get_mut(&id_key(reservation_id))
                    .ok_or(RailError::UnknownReservation)?;
                if reservation.status != ReservationStatus::Active {
                    return Err(RailError::ReservationUnavailable);
                }
                reservation.status = ReservationStatus::Settled;
            }
            SettledAction::Issue {
                reservation_id: None,
                ..
            } => {}
            SettledAction::Release { hold_id, .. } => {
                let hold = self
                    .holds
                    .get_mut(&id_key(hold_id))
                    .ok_or(RailError::UnknownHold)?;
                if hold.status != HoldStatus::Active {
                    return Err(RailError::HoldUnavailable);
                }
                hold.status = HoldStatus::Released;
                hold.settlement_digest = Some(statement);
            }
            SettledAction::Claim {
                hold_id,
                amount_commitment,
                ..
            } => {
                let hold = self
                    .holds
                    .get_mut(&id_key(hold_id))
                    .ok_or(RailError::UnknownHold)?;
                if hold.status != HoldStatus::Active
                    || hold.coverage_commitment != *amount_commitment
                {
                    return Err(RailError::HoldUnavailable);
                }
                hold.status = HoldStatus::Consumed;
                hold.settlement_digest = Some(statement);
            }
        }
        self.settlements.insert(key, attestation);
        Ok(statement)
    }

    /// Structural check of persisted state: every record well formed, every
    /// settlement consistent with the hold or reservation it moved.
    pub fn validate(&self) -> Result<(), RailError> {
        if self.rail_id == ZERO {
            return Err(RailError::InvalidRecord);
        }
        for (key, operator) in &self.operators {
            operator.validate()?;
            if key != &id_key(&operator.operator_id) {
                return Err(RailError::InvalidRecord);
            }
        }
        for (key, hold) in &self.holds {
            if key != &id_key(&hold.hold_id)
                || (hold.status == HoldStatus::Active) != hold.settlement_digest.is_none()
                || hold
                    .settlement_digest
                    .is_some_and(|digest| !self.settlements.contains_key(&id_key(&digest)))
            {
                return Err(RailError::InvalidRecord);
            }
        }
        for (key, reservation) in &self.reservations {
            if key != &id_key(&reservation.reservation_id) {
                return Err(RailError::InvalidRecord);
            }
        }
        for (key, attestation) in &self.settlements {
            let statement = attestation.statement()?;
            if key != &id_key(&statement) || attestation.rail_id != self.rail_id {
                return Err(RailError::InvalidRecord);
            }
            let operator = self
                .operators
                .get(&id_key(&attestation.operator_id))
                .ok_or(RailError::UnknownOperator)?;
            verify_key_signature(&operator.public_key, &statement, &attestation.signature)
                .map_err(|_| RailError::InvalidSignature)?;
        }
        Ok(())
    }

    fn verify_operator(
        &self,
        operator_id: &Identifier,
        statement: &Commitment,
        signature: &[u8],
        now: u64,
    ) -> Result<(), RailError> {
        let operator = self
            .operators
            .get(&id_key(operator_id))
            .ok_or(RailError::UnknownOperator)?;
        if !operator.active_at(now) {
            return Err(RailError::UnknownOperator);
        }
        verify_key_signature(&operator.public_key, statement, signature)
            .map_err(|_| RailError::InvalidSignature)
    }

    fn consume(&mut self, operation_id: &Identifier) -> Result<(), RailError> {
        if *operation_id == ZERO || !self.used_operations.insert(id_key(operation_id)) {
            return Err(RailError::Replay);
        }
        Ok(())
    }

    /// The applied settlement whose digest the evidence names, if the
    /// witness is that settlement.
    fn applied(
        &self,
        evidence: &aethel_types::SettlementEvidence,
        witness: &SettlementAttestation,
    ) -> Result<&SettlementAttestation, RailError> {
        if witness.rail_id != self.rail_id || evidence.rail_id != self.rail_id {
            return Err(RailError::ForeignRail);
        }
        let statement = witness.statement()?;
        if statement != evidence.settlement_digest
            || witness.instruction_digest != evidence.instruction_digest
            || evidence.proof_digest.is_some()
        {
            return Err(RailError::Mismatch);
        }
        let applied = self
            .settlements
            .get(&id_key(&statement))
            .ok_or(RailError::Mismatch)?;
        if applied != witness {
            return Err(RailError::Mismatch);
        }
        Ok(applied)
    }
}

impl SettlementRail for AttestedRail {
    type Witness = SettlementAttestation;
    type Error = RailError;

    fn rail_id(&self) -> RailId {
        self.rail_id
    }

    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), RailError> {
        let backing = &context.guarantee.backing;
        let authority = context
            .provider
            .guarantee_authority
            .ok_or(RailError::BackingUnavailable)?;
        let hold = self.hold(&backing.hold_id).ok_or(RailError::UnknownHold)?;
        if backing.rail_id != self.rail_id
            || authority.rail_id != self.rail_id
            || hold.facility_id != backing.facility_id
            || hold.authority_id != authority.authority_id
            || hold.asset_id != context.stream.settlement_asset_id
            || hold.coverage_commitment != context.guarantee.coverage_commitment
            || hold.status != HoldStatus::Active
            || hold.expires_at < context.guarantee.valid_until
        {
            return Err(RailError::BackingUnavailable);
        }
        Ok(())
    }

    fn verify_funding_backing(&self, context: &FundingBackingContext<'_>) -> Result<(), RailError> {
        let backing = &context.quote.backing;
        let reservation = self
            .reservation(&backing.reservation_id)
            .ok_or(RailError::UnknownReservation)?;
        if backing.rail_id != self.rail_id
            || reservation.asset_id != backing.asset_id
            || reservation.asset_id != context.stream.settlement_asset_id
            || reservation.amount_commitment != context.quote.advance_commitment
            || reservation.status != ReservationStatus::Active
            || reservation.expires_at < context.quote.valid_until
        {
            return Err(RailError::BackingUnavailable);
        }
        Ok(())
    }

    fn verify_issuance(
        &self,
        context: &IssuanceContext<'_>,
        witness: &SettlementAttestation,
    ) -> Result<(), RailError> {
        let applied = self.applied(&context.issuance.evidence, witness)?;
        let issuance = context.issuance;
        let SettledAction::Issue {
            issuance_id,
            request_id,
            series_id,
            receivable_reference,
            face_value_commitment,
            owner_commitment,
            reservation_id,
        } = &applied.action
        else {
            return Err(RailError::Mismatch);
        };
        let expected_reservation = context.funding.map(|quote| quote.backing.reservation_id);
        if *issuance_id != issuance.issuance_id
            || *request_id != issuance.request_id
            || *series_id != issuance.series_id
            || *receivable_reference != issuance.receivable_reference
            || *face_value_commitment != issuance.face_value_commitment
            || *owner_commitment != issuance.owner_commitment
            || *reservation_id != expected_reservation
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(RailError::Mismatch);
        }
        if let Some(reservation_id) = reservation_id {
            let reservation = self
                .reservation(reservation_id)
                .ok_or(RailError::UnknownReservation)?;
            if reservation.status != ReservationStatus::Settled {
                return Err(RailError::ReservationUnavailable);
            }
        }
        if let Some(guarantee) = context.guarantee {
            let hold = self
                .hold(&guarantee.backing.hold_id)
                .ok_or(RailError::UnknownHold)?;
            if hold.status != HoldStatus::Active {
                return Err(RailError::HoldUnavailable);
            }
        }
        Ok(())
    }

    fn verify_release(
        &self,
        context: &ReleaseContext<'_>,
        witness: &SettlementAttestation,
    ) -> Result<(), RailError> {
        let applied = self.applied(&context.release.evidence, witness)?;
        let SettledAction::Release {
            guarantee_id,
            hold_id,
        } = &applied.action
        else {
            return Err(RailError::Mismatch);
        };
        if *guarantee_id != context.guarantee.guarantee_id
            || *hold_id != context.guarantee.backing.hold_id
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(RailError::Mismatch);
        }
        let hold = self.hold(hold_id).ok_or(RailError::UnknownHold)?;
        if hold.status != HoldStatus::Released
            || hold.settlement_digest != Some(context.release.evidence.settlement_digest)
        {
            return Err(RailError::HoldUnavailable);
        }
        Ok(())
    }

    fn verify_claim(
        &self,
        context: &ClaimContext<'_>,
        witness: &SettlementAttestation,
    ) -> Result<(), RailError> {
        let applied = self.applied(&context.claim.evidence, witness)?;
        let SettledAction::Claim {
            claim_id,
            issuance_id,
            hold_id,
            amount_commitment,
            recipient_commitment,
        } = &applied.action
        else {
            return Err(RailError::Mismatch);
        };
        if *claim_id != context.claim.claim_id
            || *issuance_id != context.claim.issuance_id
            || *hold_id != context.guarantee.backing.hold_id
            || *amount_commitment != context.claim.claim_amount_commitment
            || *amount_commitment != context.guarantee.coverage_commitment
            || *recipient_commitment != context.claim.recovery_recipient_commitment
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(RailError::Mismatch);
        }
        let hold = self.hold(hold_id).ok_or(RailError::UnknownHold)?;
        if hold.status != HoldStatus::Consumed
            || hold.settlement_digest != Some(context.claim.evidence.settlement_digest)
        {
            return Err(RailError::HoldUnavailable);
        }
        Ok(())
    }
}

/// Signs a rail record with an operator's Ed25519 key. Records are validated
/// first, so a malformed record is never signed.
pub mod sign {
    use ed25519_dalek::{Signer, SigningKey};

    use super::{RailError, RecordHold, RecordReservation, SettlementAttestation};

    pub fn hold(request: &mut RecordHold, key: &SigningKey) -> Result<(), RailError> {
        let statement = request.statement()?;
        request.signature = key.sign(&statement).to_bytes().to_vec();
        Ok(())
    }

    pub fn reservation(request: &mut RecordReservation, key: &SigningKey) -> Result<(), RailError> {
        let statement = request.statement()?;
        request.signature = key.sign(&statement).to_bytes().to_vec();
        Ok(())
    }

    pub fn settlement(
        attestation: &mut SettlementAttestation,
        key: &SigningKey,
    ) -> Result<(), RailError> {
        let statement = attestation.statement()?;
        attestation.signature = key.sign(&statement).to_bytes().to_vec();
        Ok(())
    }
}
