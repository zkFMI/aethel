//! Live [`EvmStablecoinRail`] implementing [`aethel_core::SettlementRail`]
//! with atomic 2-phase validation-then-commit, full snapshot persistence /
//! fail-closed restoration (`validate()`), and crash-safe book reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use aethel_core::{
    ClaimContext, FundingBackingContext, GuaranteeBackingContext, IssuanceContext, ReleaseContext,
    SettlementRail,
};
use aethel_types::{
    id_key, is_hex_id, signed_time_has_arrived, valid_time, Commitment, Identifier, RailId,
    SettlementEvidence, ZERO,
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
    EvmActionAttestation, EvmRailError, EvmSettledAction, EvmStablecoinRailSnapshot,
    EvmStablecoinWitness, HoldRecord, HoldStatus, OperatorStatus, PqOperator, RecordHold,
    RecordReservation, RegisterPqOperator, ReservationRecord, ReservationStatus,
    SettlementSyncStatus, VerifiedOnChainProof,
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
    verified_proofs: BTreeMap<String, VerifiedOnChainProof>,
    sync_status: BTreeMap<String, SettlementSyncStatus>,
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
            verified_proofs: BTreeMap::new(),
            sync_status: BTreeMap::new(),
            used_operations: BTreeSet::new(),
        })
    }

    /// Exports the complete persistent rail state separated from runtime deps.
    pub fn snapshot(&self) -> EvmStablecoinRailSnapshot {
        EvmStablecoinRailSnapshot {
            spec: self.spec.clone(),
            rail_id: self.rail_id,
            asset_id: self.asset_id,
            operators: self.operators.clone(),
            holds: self.holds.clone(),
            reservations: self.reservations.clone(),
            applied_actions: self.applied_actions.clone(),
            verified_proofs: self.verified_proofs.clone(),
            sync_status: self.sync_status.clone(),
            used_operations: self.used_operations.clone(),
        }
    }

    /// Restores a rail from a persisted snapshot and fail-closed validates every
    /// internal invariant and hybrid PQ signature before returning.
    pub fn restore(
        snapshot: EvmStablecoinRailSnapshot,
        authorities: &'a AuthoritySet,
        verifier: &'a EvmFinalityVerifier,
    ) -> Result<Self, EvmRailError> {
        let rail = Self {
            spec: snapshot.spec,
            rail_id: snapshot.rail_id,
            asset_id: snapshot.asset_id,
            authorities,
            verifier,
            operators: snapshot.operators,
            holds: snapshot.holds,
            reservations: snapshot.reservations,
            applied_actions: snapshot.applied_actions,
            verified_proofs: snapshot.verified_proofs,
            sync_status: snapshot.sync_status,
            used_operations: snapshot.used_operations,
        };
        rail.validate()?;
        Ok(rail)
    }

    /// Structural and cryptographic integrity check of the rail state.
    pub fn validate(&self) -> Result<(), EvmRailError> {
        let expected_rail_id = self.spec.rail_id().map_err(|_| EvmRailError::InvalidSpec)?;
        let expected_asset_id = self
            .spec
            .asset_id()
            .map_err(|_| EvmRailError::InvalidSpec)?;
        if self.rail_id != expected_rail_id || self.asset_id != expected_asset_id {
            return Err(EvmRailError::InvalidSpec);
        }
        for (key, op) in &self.operators {
            op.validate()?;
            if key != &id_key(&op.operator_id) {
                return Err(EvmRailError::InvalidRecord);
            }
        }
        for (key, hold) in &self.holds {
            if key != &id_key(&hold.hold_id)
                || hold.asset_id != self.asset_id
                || (hold.status == HoldStatus::Active) != hold.settlement_digest.is_none()
                || hold
                    .settlement_digest
                    .is_some_and(|d| !self.applied_actions.contains_key(&id_key(&d)))
            {
                return Err(EvmRailError::InvalidRecord);
            }
        }
        for (key, res) in &self.reservations {
            if key != &id_key(&res.reservation_id) || res.asset_id != self.asset_id {
                return Err(EvmRailError::InvalidRecord);
            }
        }
        for (key, att) in &self.applied_actions {
            let statement = att.statement()?;
            if att.rail_id != self.rail_id {
                return Err(EvmRailError::ForeignRail);
            }
            let op = self
                .operators
                .get(&id_key(&att.operator_id))
                .ok_or(EvmRailError::UnknownOperator)?;
            HybridVerifier
                .verify_hybrid(
                    KeyPurpose::Attestation,
                    &op.key.public_key,
                    &statement,
                    &att.signature,
                )
                .map_err(|_| EvmRailError::InvalidSignature)?;
            if !self.sync_status.contains_key(key) {
                return Err(EvmRailError::InvalidRecord);
            }
            match &att.action {
                EvmSettledAction::Release { .. } => {
                    if key != &id_key(&statement) || self.verified_proofs.contains_key(key) {
                        return Err(EvmRailError::InvalidRecord);
                    }
                }
                EvmSettledAction::Issue { .. } | EvmSettledAction::Claim { .. } => {
                    if key != &id_key(&att.evm_receipt_digest) {
                        return Err(EvmRailError::InvalidRecord);
                    }
                    let proof = self
                        .verified_proofs
                        .get(key)
                        .ok_or(EvmRailError::InvalidRecord)?;
                    if proof.receipt_digest != att.evm_receipt_digest
                        || proof.plan_digest != att.instruction_digest
                        || Some(proof.pqc_conservation_digest) != att.proof_digest
                    {
                        return Err(EvmRailError::InvalidRecord);
                    }
                }
            }
        }
        if self.sync_status.len() != self.applied_actions.len()
            || self
                .verified_proofs
                .keys()
                .any(|k| !self.applied_actions.contains_key(k))
            || self.used_operations.iter().any(|op| !is_hex_id(op))
        {
            return Err(EvmRailError::InvalidRecord);
        }
        Ok(())
    }

    pub fn spec(&self) -> &StablecoinAssetSpec {
        &self.spec
    }

    pub fn asset_id(&self) -> Identifier {
        self.asset_id
    }

    pub fn hold(&self, hold_id: &Identifier) -> Option<&HoldRecord> {
        self.holds.get(&id_key(hold_id))
    }

    pub fn reservation(&self, reservation_id: &Identifier) -> Option<&ReservationRecord> {
        self.reservations.get(&id_key(reservation_id))
    }

    pub fn sync_status(&self, settlement_digest: &Commitment) -> Option<SettlementSyncStatus> {
        self.sync_status.get(&id_key(settlement_digest)).copied()
    }

    /// Lists all applied rail actions not yet confirmed committed to `AethelBook`
    /// so a host process can resume idempotently after a crash.
    pub fn pending_book_reconciliations(&self) -> Vec<(Commitment, &EvmActionAttestation)> {
        self.applied_actions
            .iter()
            .filter_map(|(k, att)| {
                matches!(
                    self.sync_status.get(k),
                    Some(SettlementSyncStatus::AppliedToRailPendingBook)
                )
                .then(|| {
                    let digest = match att.action {
                        EvmSettledAction::Release { .. } => att.statement().unwrap_or(ZERO),
                        EvmSettledAction::Issue { .. } | EvmSettledAction::Claim { .. } => {
                            att.evm_receipt_digest
                        }
                    };
                    (digest, att)
                })
            })
            .collect()
    }

    /// Marks an already-applied rail settlement as reconciled with `AethelBook`
    /// at `book_root`. Idempotent if re-called with the identical `book_root`.
    pub fn reconcile_book_commit(
        &mut self,
        settlement_digest: &Commitment,
        book_root: Commitment,
        now: u64,
    ) -> Result<(), EvmRailError> {
        if *settlement_digest == ZERO || book_root == ZERO || !valid_time(now) {
            return Err(EvmRailError::InvalidReconciliation);
        }
        let key = id_key(settlement_digest);
        let status = self
            .sync_status
            .get_mut(&key)
            .ok_or(EvmRailError::InvalidReconciliation)?;
        match *status {
            SettlementSyncStatus::AppliedToRailPendingBook => {
                *status = SettlementSyncStatus::ReconciledWithBook {
                    book_root,
                    reconciled_at: now,
                };
                Ok(())
            }
            SettlementSyncStatus::ReconciledWithBook {
                book_root: existing,
                ..
            } if existing == book_root => Ok(()),
            SettlementSyncStatus::ReconciledWithBook { .. } => {
                Err(EvmRailError::InvalidReconciliation)
            }
        }
    }

    pub fn register_operator(
        &mut self,
        request: RegisterPqOperator,
    ) -> Result<Commitment, EvmRailError> {
        // Phase 1: read-only validation
        let statement = request.statement()?;
        let key = id_key(&request.operator.operator_id);
        if self.operators.contains_key(&key) {
            return Err(EvmRailError::InvalidOperator);
        }
        self.ensure_unused_operation(&request.operation_id)?;
        // Phase 2: atomic commit
        self.record_used_operation(&request.operation_id);
        self.operators.insert(key, request.operator);
        Ok(statement)
    }

    pub fn revoke_operator(&mut self, operator_id: &Identifier) -> Result<(), EvmRailError> {
        let op = self
            .operators
            .get_mut(&id_key(operator_id))
            .ok_or(EvmRailError::UnknownOperator)?;
        op.status = OperatorStatus::Revoked;
        Ok(())
    }

    pub fn record_hold(
        &mut self,
        request: RecordHold,
        now: u64,
    ) -> Result<Commitment, EvmRailError> {
        let statement = request.statement(&self.asset_id)?;
        self.verify_operator(&request.operator_id, &statement, &request.signature, now)?;
        let key = id_key(&request.hold.hold_id);
        if self.holds.contains_key(&key) {
            return Err(EvmRailError::InvalidRecord);
        }
        self.ensure_unused_operation(&request.operation_id)?;
        self.record_used_operation(&request.operation_id);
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
        self.ensure_unused_operation(&request.operation_id)?;
        self.record_used_operation(&request.operation_id);
        self.reservations.insert(key, request.reservation);
        Ok(statement)
    }

    /// Atomically verifies the finalized EVM transaction and PQ operator
    /// attestation, then commits state changes only after ALL checks succeed
    /// (zero partial mutation on error).
    pub fn apply_onchain_settlement(
        &mut self,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmRailError> {
        // Phase 1: Pure read-only validation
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
        self.verify_operator(
            &attestation.operator_id,
            &statement,
            &attestation.signature,
            now,
        )?;
        self.ensure_unused_operation(&attestation.attestation_id)?;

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
            || attestation.settled_at < verified.included_at
        {
            return Err(EvmRailError::Mismatch);
        }

        let key = id_key(&verified.receipt.receipt_digest);
        if self.applied_actions.contains_key(&key) {
            return Err(EvmRailError::Replay);
        }

        // Pre-validate reservation / hold existence & state BEFORE mutating anything.
        match &attestation.action {
            EvmSettledAction::Issue {
                reservation_id: Some(res_id),
                ..
            } => {
                let res = self
                    .reservations
                    .get(&id_key(res_id))
                    .ok_or(EvmRailError::UnknownReservation)?;
                if res.status != ReservationStatus::Active {
                    return Err(EvmRailError::ReservationUnavailable);
                }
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
                    .get(&id_key(hold_id))
                    .ok_or(EvmRailError::UnknownHold)?;
                if hold.status != HoldStatus::Active
                    || hold.coverage_commitment != *amount_commitment
                {
                    return Err(EvmRailError::HoldUnavailable);
                }
            }
            EvmSettledAction::Release { .. } => unreachable!(),
        }

        // Phase 2: Infallible atomic commit
        match &attestation.action {
            EvmSettledAction::Issue {
                reservation_id: Some(res_id),
                ..
            } => {
                self.reservations
                    .get_mut(&id_key(res_id))
                    .expect("validated above")
                    .status = ReservationStatus::Settled;
            }
            EvmSettledAction::Issue {
                reservation_id: None,
                ..
            } => {}
            EvmSettledAction::Claim { hold_id, .. } => {
                let hold = self
                    .holds
                    .get_mut(&id_key(hold_id))
                    .expect("validated above");
                hold.status = HoldStatus::Consumed;
                hold.settlement_digest = Some(verified.receipt.receipt_digest);
            }
            EvmSettledAction::Release { .. } => unreachable!(),
        }

        self.record_used_operation(&attestation.attestation_id);
        self.verified_proofs.insert(
            key.clone(),
            VerifiedOnChainProof {
                plan_digest,
                pqc_conservation_digest: plan.pqc_conservation_digest,
                receipt_digest: verified.receipt.receipt_digest,
                tx_hash,
                block_number: verified.block_number,
                block_hash: verified.block_hash,
                included_at: verified.included_at,
                finalized_at: verified.receipt.finalized_at,
            },
        );
        self.sync_status
            .insert(key.clone(), SettlementSyncStatus::AppliedToRailPendingBook);
        self.applied_actions.insert(key, attestation);
        Ok(verified)
    }

    /// Atomically applies an off-chain PQ-signed hold release (zero partial
    /// mutation on error).
    pub fn apply_release(
        &mut self,
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<Commitment, EvmRailError> {
        // Phase 1: Pure read-only validation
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
        self.verify_operator(
            &attestation.operator_id,
            &statement,
            &attestation.signature,
            now,
        )?;
        self.ensure_unused_operation(&attestation.attestation_id)?;

        let key = id_key(&statement);
        if self.applied_actions.contains_key(&key) {
            return Err(EvmRailError::Replay);
        }
        let hold = self
            .holds
            .get(&id_key(&hold_id))
            .ok_or(EvmRailError::UnknownHold)?;
        if hold.status != HoldStatus::Active {
            return Err(EvmRailError::HoldUnavailable);
        }

        // Phase 2: Infallible atomic commit
        let hold_mut = self
            .holds
            .get_mut(&id_key(&hold_id))
            .expect("validated above");
        hold_mut.status = HoldStatus::Released;
        hold_mut.settlement_digest = Some(statement);
        self.record_used_operation(&attestation.attestation_id);
        self.sync_status
            .insert(key.clone(), SettlementSyncStatus::AppliedToRailPendingBook);
        self.applied_actions.insert(key, attestation);
        Ok(statement)
    }

    /// Optional live RPC re-verification of an already-applied on-chain settlement.
    pub fn reverify_applied_onchain_live(
        &self,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        now: u64,
    ) -> Result<VerifiedEvmSettlement, EvmRailError> {
        self.verifier
            .verify_plan_settlement(self.authorities, plan, tx_hash, now)
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))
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

    fn ensure_unused_operation(&self, operation_id: &Identifier) -> Result<(), EvmRailError> {
        if *operation_id == ZERO || self.used_operations.contains(&id_key(operation_id)) {
            return Err(EvmRailError::Replay);
        }
        Ok(())
    }

    fn record_used_operation(&mut self, operation_id: &Identifier) {
        self.used_operations.insert(id_key(operation_id));
    }

    /// Verifies that the supplied witness matches the already-finalized,
    /// persisted `VerifiedOnChainProof` and `applied_actions` record without
    /// repeating redundant RPC quorum calls inside the same book transition.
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
        plan.validate(self.authorities, now)
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;
        let plan_digest = plan
            .plan_digest()
            .map_err(|e| EvmRailError::EvmVerification(e.to_string()))?;

        let key = id_key(&evidence.settlement_digest);
        let proof = self
            .verified_proofs
            .get(&key)
            .ok_or(EvmRailError::Mismatch)?;
        if proof.tx_hash != tx_hash
            || proof.plan_digest != plan_digest
            || proof.receipt_digest != evidence.settlement_digest
            || proof.pqc_conservation_digest != plan.pqc_conservation_digest
            || evidence.instruction_digest != plan_digest
            || evidence.proof_digest != Some(plan.pqc_conservation_digest)
        {
            return Err(EvmRailError::Mismatch);
        }
        let applied = self
            .applied_actions
            .get(&key)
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
