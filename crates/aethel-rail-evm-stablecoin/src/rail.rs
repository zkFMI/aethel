//! Live [`EvmStablecoinRail`] implementing [`aethel_core::SettlementRail`].

use std::collections::{BTreeMap, BTreeSet};

use aethel_core::{
    ClaimContext, FundingBackingContext, GuaranteeBackingContext, IssuanceContext, ReleaseContext,
    SettlementRail,
};
use aethel_types::{
    id_key, signed_time_has_arrived, Commitment, Identifier, RailId, SettlementEvidence, ZERO,
};
use deccp_core::AuthoritySet;
use deccp_evm_settlement::{
    EvmFinalityVerifier, StablecoinAssetSpec, StablecoinSettlementPlan, VerifiedEvmSettlement,
};
use zkfmi_crypto::{
    hybrid::signature::{HybridSignature, HybridVerifier},
    key::KeyPurpose,
};

use crate::records::{
    EvmActionAttestation, EvmRailError, EvmSettledAction, EvmStablecoinWitness, HoldRecord,
    HoldStatus, PqOperator, RecordHold, RecordReservation, RegisterPqOperator, ReservationRecord,
    ReservationStatus,
};

pub struct EvmStablecoinRail<'a> {
    spec: StablecoinAssetSpec,
    rail_id: RailId,
    asset_id: Identifier,
    authorities: &'a AuthoritySet,
    verifier: &'a EvmFinalityVerifier,
    operators: BTreeMap<String, PqOperator>,
    holds: BTreeMap<String, HoldRecord>,
    reservations: BTreeMap<String, ReservationRecord>,
    applied_actions: BTreeMap<String, EvmActionAttestation>,
    used_operations: BTreeSet<String>,
}

impl<'a> EvmStablecoinRail<'a> {
    pub fn new(
        spec: StablecoinAssetSpec,
        authorities: &'a AuthoritySet,
        verifier: &'a EvmFinalityVerifier,
    ) -> Result<Self, EvmRailError> {
        let rail_id = spec.rail_id().map_err(|_| EvmRailError::InvalidSpec)?;
        let asset_id = spec.asset_id().map_err(|_| EvmRailError::InvalidSpec)?;
        Ok(Self {
            spec,
            rail_id,
            asset_id,
            authorities,
            verifier,
            operators: BTreeMap::new(),
            holds: BTreeMap::new(),
            reservations: BTreeMap::new(),
            applied_actions: BTreeMap::new(),
            used_operations: BTreeSet::new(),
        })
    }

    pub fn spec(&self) -> &StablecoinAssetSpec {
        &self.spec
    }

    pub fn asset_id(&self) -> Identifier {
        self.asset_id
    }

    pub fn register_operator(
        &mut self,
        request: RegisterPqOperator,
    ) -> Result<Commitment, EvmRailError> {
        let statement = request.statement()?;
        let key = id_key(&request.operator.operator_id);
        if self.operators.contains_key(&key) {
            return Err(EvmRailError::InvalidOperator);
        }
        self.consume(&request.operation_id)?;
        self.operators.insert(key, request.operator);
        Ok(statement)
    }

    pub fn record_hold(&mut self, request: RecordHold, now: u64) -> Result<Commitment, EvmRailError> {
        let statement = request.statement(&self.asset_id)?;
        self.verify_operator(&request.operator_id, &statement, &request.signature, now)?;
        let key = id_key(&request.hold.hold_id);
        if self.holds.contains_key(&key) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.consume(&request.operation_id)?;
        self.holds.insert(key, request.hold);
        Ok(statement)
    }

    pub fn record_reservation(
        &mut self,
        request: RecordReservation,
        now: u64,
    ) -> Result<Commitment, EvmRailError> {
        let statement = request.statement(&self.asset_id)?;
        self.verify_operator(&request.operator_id, &statement, &request.signature, now)?;
        let key = id_key(&request.reservation.reservation_id);
        if self.reservations.contains_key(&key) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.consume(&request.operation_id)?;
        self.reservations.insert(key, request.reservation);
        Ok(statement)
    }

    pub fn apply_onchain_settlement(
        &mut self,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmRailError> {
        if matches!(attestation.action, EvmSettledAction::Release { .. }) {
            return Err(EvmRailError::InvalidRecord);
        }
        if plan.rail_id != self.rail_id || attestation.rail_id != self.rail_id {
            return Err(EvmRailError::ForeignRail);
        }
        let statement = attestation.statement()?;
        if !signed_time_has_arrived(attestation.settled_at, now) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.verify_operator(&attestation.operator_id, &statement, &attestation.signature, now)?;

        let verified = self
            .verifier
            .verify_plan_settlement(self.authorities, plan, tx_hash, now)
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;

        let plan_digest = plan
            .plan_digest()
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;
        if attestation.instruction_digest != plan_digest
            || attestation.evm_receipt_digest != verified.receipt.receipt_digest
            || attestation.proof_digest != Some(plan.pqc_conservation_digest)
            || attestation.settled_at < verified.receipt.finalized_at
        {
            return Err(EvmRailError::Mismatch);
        }

        let key = id_key(&verified.receipt.receipt_digest);
        if self.applied_actions.contains_key(&key) {
            return Err(EvmRailError::Replay);
        }
        self.consume(&attestation.attestation_id)?;

        match &attestation.action {
            EvmSettledAction::Issue {
                reservation_id: Some(res_id),
                ..
            } => {
                let res = self
                    .reservations
                    .get_mut(&id_key(res_id))
                    .ok_or(EvmRailError::UnknownReservation)?;
                if res.status != ReservationStatus::Active {
                    return Err(EvmRailError::ReservationUnavailable);
                }
                res.status = ReservationStatus::Settled;
            }
            EvmSettledAction::Issue {
                reservation_id: None,
                ..
            } => {}
            EvmSettledAction::Claim {
                hold_id,
                amount_commitment,
                ..
            } => {
                let hold = self
                    .holds
                    .get_mut(&id_key(hold_id))
                    .ok_or(EvmRailError::UnknownHold)?;
                if hold.status != HoldStatus::Active
                    || hold.coverage_commitment != *amount_commitment
                {
                    return Err(EvmRailError::HoldUnavailable);
                }
                hold.status = HoldStatus::Consumed;
                hold.settlement_digest = Some(verified.receipt.receipt_digest);
            }
            EvmSettledAction::Release { .. } => unreachable!(),
        }

        self.applied_actions.insert(key, attestation);
        Ok(verified)
    }

    pub fn apply_release(
        &mut self,
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<Commitment, EvmRailError> {
        let EvmSettledAction::Release { hold_id, .. } = attestation.action else {
            return Err(EvmRailError::InvalidRecord);
        };
        if attestation.rail_id != self.rail_id {
            return Err(EvmRailError::ForeignRail);
        }
        let statement = attestation.statement()?;
        if !signed_time_has_arrived(attestation.settled_at, now) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.verify_operator(&attestation.operator_id, &statement, &attestation.signature, now)?;
        let key = id_key(&statement);
        if self.applied_actions.contains_key(&key) {
            return Err(EvmRailError::Replay);
        }
        self.consume(&attestation.attestation_id)?;
        let hold = self
            .holds
            .get_mut(&id_key(&hold_id))
            .ok_or(EvmRailError::UnknownHold)?;
        if hold.status != HoldStatus::Active {
            return Err(EvmRailError::HoldUnavailable);
        }
        hold.status = HoldStatus::Released;
        hold.settlement_digest = Some(statement);
        self.applied_actions.insert(key, attestation);
        Ok(statement)
    }

    fn verify_operator(
        &self,
        operator_id: &Identifier,
        statement: &Commitment,
        signature: &HybridSignature,
        now: u64,
    ) -> Result<(), EvmRailError> {
        let op = self
            .operators
            .get(&id_key(operator_id))
            .ok_or(EvmRailError::UnknownOperator)?;
        if !op.active_at(now) {
            return Err(EvmRailError::UnknownOperator);
        }
        HybridVerifier
            .verify_hybrid(
                KeyPurpose::Attestation,
                &op.key.public_key,
                statement,
                signature,
            )
            .map_err(|_| EvmRailError::InvalidSignature)
    }

    fn consume(&mut self, operation_id: &Identifier) -> Result<(), EvmRailError> {
        if *operation_id == ZERO || !self.used_operations.insert(id_key(operation_id)) {
            return Err(EvmRailError::Replay);
        }
        Ok(())
    }

    fn verify_applied_onchain(
        &self,
        evidence: &SettlementEvidence,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        attestation: &EvmActionAttestation,
        now: u64,
    ) -> Result<&EvmActionAttestation, EvmRailError> {
        if evidence.rail_id != self.rail_id
            || plan.rail_id != self.rail_id
            || attestation.rail_id != self.rail_id
        {
            return Err(EvmRailError::ForeignRail);
        }
        let verified = self
            .verifier
            .verify_plan_settlement(self.authorities, plan, tx_hash, now)
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;
        let plan_digest = plan
            .plan_digest()
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;
        if evidence.instruction_digest != plan_digest
            || evidence.settlement_digest != verified.receipt.receipt_digest
            || evidence.proof_digest != Some(plan.pqc_conservation_digest)
        {
            return Err(EvmRailError::Mismatch);
        }
        let applied = self
            .applied_actions
            .get(&id_key(&verified.receipt.receipt_digest))
            .ok_or(EvmRailError::Mismatch)?;
        if applied != attestation {
            return Err(EvmRailError::Mismatch);
        }
        Ok(applied)
    }
}

impl SettlementRail for EvmStablecoinRail<'_> {
    type Witness = EvmStablecoinWitness;
    type Error = EvmRailError;

    fn rail_id(&self) -> RailId {
        self.rail_id
    }

    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), EvmRailError> {
        let backing = &context.guarantee.backing;
        let authority = context
            .provider
            .guarantee_authority
            .ok_or(EvmRailError::BackingUnavailable)?;
        let hold = self
            .holds
            .get(&id_key(&backing.hold_id))
            .ok_or(EvmRailError::UnknownHold)?;
        if backing.rail_id != self.rail_id
            || authority.rail_id != self.rail_id
            || hold.facility_id != backing.facility_id
            || hold.authority_id != authority.authority_id
            || hold.asset_id != self.asset_id
            || hold.asset_id != context.stream.settlement_asset_id
            || hold.coverage_commitment != context.guarantee.coverage_commitment
            || hold.status != HoldStatus::Active
            || hold.expires_at < context.guarantee.valid_until
        {
            return Err(EvmRailError::BackingUnavailable);
        }
        Ok(())
    }

    fn verify_funding_backing(
        &self,
        context: &FundingBackingContext<'_>,
    ) -> Result<(), EvmRailError> {
        let backing = &context.quote.backing;
        let res = self
            .reservations
            .get(&id_key(&backing.reservation_id))
            .ok_or(EvmRailError::UnknownReservation)?;
        if backing.rail_id != self.rail_id
            || res.asset_id != self.asset_id
            || res.asset_id != backing.asset_id
            || res.asset_id != context.stream.settlement_asset_id
            || res.amount_commitment != context.quote.advance_commitment
            || res.status != ReservationStatus::Active
            || res.expires_at < context.quote.valid_until
        {
            return Err(EvmRailError::BackingUnavailable);
        }
        Ok(())
    }

    fn verify_issuance(
        &self,
        context: &IssuanceContext<'_>,
        witness: &EvmStablecoinWitness,
    ) -> Result<(), EvmRailError> {
        let EvmStablecoinWitness::OnChain {
            plan,
            tx_hash,
            attestation,
        } = witness
        else {
            return Err(EvmRailError::Mismatch);
        };
        let applied = self.verify_applied_onchain(
            &context.issuance.evidence,
            plan,
            *tx_hash,
            attestation,
            context.now,
        )?;
        let EvmSettledAction::Issue {
            issuance_id,
            request_id,
            series_id,
            receivable_reference,
            face_value_commitment,
            owner_commitment,
            reservation_id,
        } = &applied.action
        else {
            return Err(EvmRailError::Mismatch);
        };
        let expected_reservation = context.funding.map(|q| q.backing.reservation_id);
        let issuance = context.issuance;
        if *issuance_id != issuance.issuance_id
            || *request_id != issuance.request_id
            || *series_id != issuance.series_id
            || *receivable_reference != issuance.receivable_reference
            || *face_value_commitment != issuance.face_value_commitment
            || *owner_commitment != issuance.owner_commitment
            || *reservation_id != expected_reservation
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(EvmRailError::Mismatch);
        }
        if let Some(res_id) = reservation_id {
            let res = self
                .reservations
                .get(&id_key(res_id))
                .ok_or(EvmRailError::UnknownReservation)?;
            if res.status != ReservationStatus::Settled {
                return Err(EvmRailError::ReservationUnavailable);
            }
        }
        if let Some(guarantee) = context.guarantee {
            let hold = self
                .holds
                .get(&id_key(&guarantee.backing.hold_id))
                .ok_or(EvmRailError::UnknownHold)?;
            if hold.status != HoldStatus::Active {
                return Err(EvmRailError::HoldUnavailable);
            }
        }
        Ok(())
    }

    fn verify_release(
        &self,
        context: &ReleaseContext<'_>,
        witness: &EvmStablecoinWitness,
    ) -> Result<(), EvmRailError> {
        let EvmStablecoinWitness::Release(attestation) = witness else {
            return Err(EvmRailError::Mismatch);
        };
        let evidence = &context.release.evidence;
        if evidence.rail_id != self.rail_id || attestation.rail_id != self.rail_id {
            return Err(EvmRailError::ForeignRail);
        }
        let statement = attestation.statement()?;
        if evidence.settlement_digest != statement
            || evidence.instruction_digest != attestation.instruction_digest
            || evidence.proof_digest.is_some()
        {
            return Err(EvmRailError::Mismatch);
        }
        let applied = self
            .applied_actions
            .get(&id_key(&statement))
            .ok_or(EvmRailError::Mismatch)?;
        if applied != attestation {
            return Err(EvmRailError::Mismatch);
        }
        let EvmSettledAction::Release {
            guarantee_id,
            hold_id,
        } = &applied.action
        else {
            return Err(EvmRailError::Mismatch);
        };
        if *guarantee_id != context.guarantee.guarantee_id
            || *hold_id != context.guarantee.backing.hold_id
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(EvmRailError::Mismatch);
        }
        let hold = self
            .holds
            .get(&id_key(hold_id))
            .ok_or(EvmRailError::UnknownHold)?;
        if hold.status != HoldStatus::Released || hold.settlement_digest != Some(statement) {
            return Err(EvmRailError::HoldUnavailable);
        }
        Ok(())
    }

    fn verify_claim(
        &self,
        context: &ClaimContext<'_>,
        witness: &EvmStablecoinWitness,
    ) -> Result<(), EvmRailError> {
        let EvmStablecoinWitness::OnChain {
            plan,
            tx_hash,
            attestation,
        } = witness
        else {
            return Err(EvmRailError::Mismatch);
        };
        let applied = self.verify_applied_onchain(
            &context.claim.evidence,
            plan,
            *tx_hash,
            attestation,
            context.now,
        )?;
        let EvmSettledAction::Claim {
            claim_id,
            issuance_id,
            hold_id,
            amount_commitment,
            recipient_commitment,
        } = &applied.action
        else {
            return Err(EvmRailError::Mismatch);
        };
        if *claim_id != context.claim.claim_id
            || *issuance_id != context.claim.issuance_id
            || *hold_id != context.guarantee.backing.hold_id
            || *amount_commitment != context.claim.claim_amount_commitment
            || *amount_commitment != context.guarantee.coverage_commitment
            || *recipient_commitment != context.claim.recovery_recipient_commitment
            || !signed_time_has_arrived(applied.settled_at, context.now)
        {
            return Err(EvmRailError::Mismatch);
        }
        let hold = self
            .holds
            .get(&id_key(hold_id))
            .ok_or(EvmRailError::UnknownHold)?;
        if hold.status != HoldStatus::Consumed
            || hold.settlement_digest != Some(context.claim.evidence.settlement_digest)
        {
            return Err(EvmRailError::HoldUnavailable);
        }
        Ok(())
    }
}
