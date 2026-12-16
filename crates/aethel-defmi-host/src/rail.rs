//! DeFMI as Aethel's settlement rail.
//!
//! The rail reads the DeFMI ledger the host executes against: notes, credit
//! facilities and holds, cash reservations, delivery entitlements, note
//! serials and the governance-pinned settlement verifiers. The witness for an
//! issuance or a claim is the typed streaming-receivable zkPI, verified
//! against the pinned verifier before the rail compares its context with what
//! the book is about to record. A release has no zkPI of its own: its witness
//! is the DeFMI hold record, already released with the settlement digest the
//! artifact names.
//!
//! DeCCP's reservation, binding, claim and release of hidden guarantee
//! capacity stay in the execution layer around the book call; they are the
//! clearing side of the same settlement, not the rail's evidence.

use aethel_core::CreditDecision;
use aethel_core::{
    ClaimContext, FundingBackingContext, GuaranteeBackingContext, IssuanceContext, ReleaseContext,
    SettlementRail, ZERO,
};
use aethel_types::{Commitment, RailId};
use aethel_zkpi::{
    frost,
    receivable::{ProviderReference, ReceivableInstruction, ReceivableOperation, VerifyReceivable},
    receivable_wire, Bounds, Venue,
};
use defmi::settlement_verifier::settlement_verifier_key;
use defmi_avalanche_vm::state::{id_key, State as LedgerState};
use sha2::{Digest, Sha256};
use zkfmi_zk::pedersen::Pedersen;

const RAIL_ID_DOMAIN: &[u8] = b"AETHEL:RAIL:DEFMI:v1";

/// The DeFMI rail id. One per software rail, not per chain: the chain a
/// deployment settles on is fixed by the host binary and its VM id.
pub fn defmi_rail_id() -> RailId {
    Sha256::digest(RAIL_ID_DOMAIN).into()
}

/// What a DeFMI settlement witness is for each book transition.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum DefmiWitness {
    /// A verified streaming-receivable zkPI (issuance, claim).
    Instruction(Box<ReceivableInstruction>),
    /// A cash settlement executed on this same candidate ledger.
    FundedClaim(FundedClaimWitness),
    /// A release names no zkPI; the released DeFMI hold is the evidence.
    Release,
}

#[derive(Clone)]
pub struct FundedClaimWitness {
    instruction: Box<ReceivableInstruction>,
    funding: defmi_avalanche_vm::application_cash::FundedHold,
}
impl FundedClaimWitness {
    pub(crate) fn new(
        instruction: ReceivableInstruction,
        funding: defmi_avalanche_vm::application_cash::FundedHold,
    ) -> Self {
        Self {
            instruction: Box::new(instruction),
            funding,
        }
    }
}

/// The DeFMI ledger as a rail. Holds only a reference to the ledger state so
/// the book can be borrowed mutably alongside it.
pub struct DefmiRail<'a> {
    pub ledger: &'a LedgerState,
}

impl DefmiRail<'_> {
    /// Decodes and verifies a streaming-receivable zkPI against the
    /// governance-pinned verifier for its venue and epoch.
    pub fn verify_instruction(
        &self,
        raw: &[u8],
        timestamp: u64,
    ) -> Result<ReceivableInstruction, String> {
        let instruction = receivable_wire::decode(raw)
            .map_err(|error| format!("streaming-receivable zkPI wire is invalid: {error:?}"))?;
        let context = &instruction.context;
        let verifier = self
            .ledger
            .settlement_verifiers
            .get(&id_key(&settlement_verifier_key(
                context.venue_id,
                context.verifier_epoch,
            )))
            .ok_or_else(|| {
                "streaming-receivable zkPI has no governance-pinned verifier".to_string()
            })?;
        if verifier.defmi_id != context.defmi_id
            || timestamp < verifier.valid_from
            || timestamp > verifier.valid_until
        {
            return Err("streaming-receivable verifier is outside its DeFMI epoch".into());
        }
        let public = frost::keys::PublicKeyPackage::deserialize(&verifier.frost_public_package)
            .map_err(|_| "streaming-receivable FROST package is invalid".to_string())?;
        let bounds = Bounds {
            amount_bits: usize::from(verifier.amount_bits),
            price_bits: usize::from(verifier.price_bits),
            max_horizon: verifier.max_horizon,
        };
        Venue::new(Pedersen::new(b"qomm:defmi:v1"), &bounds, public)
            .require_threshold_ranges()
            .require_pq_committee(verifier.pq_committee.clone())
            .map_err(str::to_string)?
            .verify_receivable(&instruction, timestamp)
            .map_err(|error| format!("streaming-receivable zkPI verification failed: {error}"))?;
        Ok(instruction)
    }

    fn instruction(witness: &DefmiWitness) -> Result<&ReceivableInstruction, String> {
        match witness {
            DefmiWitness::Instruction(instruction) => Ok(instruction),
            DefmiWitness::FundedClaim(_) | DefmiWitness::Release => {
                Err("this Aethel transition needs a zkPI witness".into())
            }
        }
    }
}

pub fn instruction_wire_digest(instruction: &ReceivableInstruction) -> Commitment {
    Sha256::digest(receivable_wire::encode(instruction)).into()
}

/// The digest a zkPI names as the backing of a credit decision.
pub fn credit_backing_id(decision: &CreditDecision) -> Commitment {
    let mut hash = Sha256::new();
    hash.update(b"AETHEL:CREDIT-BACKING:v1");
    hash.update(decision.model_digest);
    hash.update(decision.policy_digest);
    hash.update(decision.proof_digest.unwrap_or(ZERO));
    hash.finalize().into()
}

fn credit_reference(decision: Option<&CreditDecision>) -> ProviderReference {
    decision.map_or_else(ProviderReference::absent, |decision| ProviderReference {
        artifact_id: decision.decision_id,
        provider_id: decision.provider_id,
        backing_id: credit_backing_id(decision),
    })
}

fn guarantee_reference(guarantee: Option<&aethel_core::GuaranteeCommitment>) -> ProviderReference {
    guarantee.map_or_else(ProviderReference::absent, |guarantee| ProviderReference {
        artifact_id: guarantee.guarantee_id,
        provider_id: guarantee.provider_id,
        backing_id: guarantee.backing.hold_id,
    })
}

fn funding_reference(quote: Option<&aethel_core::FundingQuote>) -> ProviderReference {
    quote.map_or_else(ProviderReference::absent, |quote| ProviderReference {
        artifact_id: quote.quote_id,
        provider_id: quote.provider_id,
        backing_id: quote.backing.reservation_id,
    })
}

impl SettlementRail for DefmiRail<'_> {
    type Witness = DefmiWitness;
    type Error = String;

    fn rail_id(&self) -> RailId {
        defmi_rail_id()
    }

    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), String> {
        let request = context.guarantee;
        let authority = context
            .provider
            .guarantee_authority
            .ok_or_else(|| "guarantee provider has no DeFMI guarantor identity".to_string())?;
        if authority.rail_id != defmi_rail_id() || request.backing.rail_id != defmi_rail_id() {
            return Err("Aethel guarantee names a rail other than DeFMI".into());
        }
        let facility = self
            .ledger
            .credit_facilities
            .get(&id_key(&request.backing.facility_id))
            .ok_or_else(|| "Aethel guarantee names an unknown DeFMI facility".to_string())?;
        let hold = self
            .ledger
            .credit_holds
            .get(&id_key(&request.backing.hold_id))
            .ok_or_else(|| "Aethel guarantee names an unknown DeFMI hold".to_string())?;
        if facility.guarantor_id != authority.authority_id
            || facility.rail_asset_id != context.stream.settlement_asset_id
            || facility.status != "active"
            || context.now < facility.valid_from
            || request.valid_until > facility.valid_until
            || hold.facility_id != request.backing.facility_id
            || hold.amount_commitment != request.coverage_commitment
            || hold.status != "active"
            || hold.settlement_digest != ZERO
            || request.valid_until > hold.expires_at
        {
            return Err("Aethel guarantee is not backed by the named live DeFMI hold".into());
        }
        Ok(())
    }

    fn verify_funding_backing(&self, context: &FundingBackingContext<'_>) -> Result<(), String> {
        let request = context.quote;
        if request.backing.rail_id != defmi_rail_id() {
            return Err("Aethel funding quote names a rail other than DeFMI".into());
        }
        let reserve = self
            .ledger
            .note_reservations
            .get(&id_key(&request.backing.reservation_id))
            .ok_or_else(|| {
                "Aethel funding quote names an unknown DeFMI cash reserve".to_string()
            })?;
        if reserve.asset_id != request.backing.asset_id
            || reserve.amount_commitment != request.advance_commitment
            || reserve.status != "active"
            || reserve.settlement_digest != ZERO
            || context.now > request.valid_until
        {
            return Err("Aethel funding quote is not backed by the named live cash reserve".into());
        }
        Ok(())
    }

    fn verify_issuance(
        &self,
        context: &IssuanceContext<'_>,
        witness: &DefmiWitness,
    ) -> Result<(), String> {
        let instruction = Self::instruction(witness)?;
        let request = context.issuance;
        let series = context.series;
        let stream = context.stream;
        let evidence = &request.evidence;
        let wire_digest = instruction_wire_digest(instruction);
        // On DeFMI the instruction is the settlement: the ledger moves both
        // legs when it accepts the zkPI, so the evidence names it twice.
        if evidence.instruction_digest != wire_digest || evidence.settlement_digest != wire_digest {
            return Err("Aethel issuance evidence differs from its canonical zkPI wire".into());
        }
        let Some(relation_proof_digest) = evidence.proof_digest else {
            return Err("Aethel issuance on DeFMI needs a relation proof digest".into());
        };
        let note = self
            .ledger
            .notes
            .get(&id_key(&request.receivable_reference))
            .ok_or_else(|| "Aethel issuance names an unknown DeFMI note".to_string())?;
        let expected_note_lock = if series.policy.allow_secondary_transfer {
            ZERO
        } else {
            request.series_id
        };
        if note.asset_id != series.receivable_asset_id
            || note.value_commitment != request.face_value_commitment
            || note.lock_id != expected_note_lock
        {
            return Err(
                "DeFMI note transfer policy, Aethel series, and face commitment differ".into(),
            );
        }
        let zk = &instruction.context;
        if zk.operation != ReceivableOperation::Issue
            || zk.aethel_domain_id != series.aethel_domain_id
            || zk.request_id != request.request_id
            || zk.action_id != request.issuance_id
            || zk.series_id != request.series_id
            || zk.stream_id != series.stream_id
            || zk.stream_state_version != request.before_stream_state_version
            || zk.before_stream_state_root != request.before_stream_state_root
            || zk.after_stream_state_root
                != context.after_stream.root().map_err(|e| e.to_string())?
            || zk.eligible_commitment != stream.eligible_commitment
            || zk.before_pledged_commitment != stream.pledged_commitment
            || zk.after_pledged_commitment != request.after_pledged_commitment
            || zk.receivable_note_id != request.receivable_reference
            || zk.settlement_asset_id != stream.settlement_asset_id
            || zk.credit != credit_reference(context.credit)
            || zk.guarantee != guarantee_reference(context.guarantee)
            || zk.funding != funding_reference(context.funding)
            || zk.policy_digest != series.policy.eligibility_policy_digest
            || zk.relation_proof_digest != relation_proof_digest
            || zk.operation_nullifier != request.allocation_nullifier
            || zk.before_aethel_root != context.before_book_root
            || instruction
                .instruction
                .amount_commitment
                .compress()
                .to_bytes()
                != request.face_value_commitment
            || instruction.instruction.payee_handle.compress().to_bytes()
                != request.owner_commitment
        {
            return Err("Aethel issuance and streaming-receivable zkPI bindings differ".into());
        }
        if series.policy.requires_confidential_subject {
            let binding = context
                .subject
                .ok_or_else(|| "confidential Aethel issuance has no subject binding".to_string())?;
            if binding.policy_digest != series.policy.eligibility_policy_digest {
                return Err("confidential Aethel subject uses another eligibility policy".into());
            }
            if let Some(decision) = context.credit {
                if decision.decision_terms_commitment != zk.eligible_commitment {
                    return Err(
                        "confidential credit-line commitment differs from zkPI eligible capacity"
                            .into(),
                    );
                }
            }
        }
        let expected_consideration = if let Some(quote) = context.funding {
            quote.advance_commitment
        } else if let Some(guarantee) = context.guarantee {
            guarantee.coverage_commitment
        } else {
            request.face_value_commitment
        };
        if instruction
            .instruction
            .price_commitment
            .compress()
            .to_bytes()
            != expected_consideration
        {
            return Err(
                "Aethel issuance zkPI consideration commitment is not funding or coverage".into(),
            );
        }
        Ok(())
    }

    fn verify_release(
        &self,
        context: &ReleaseContext<'_>,
        witness: &DefmiWitness,
    ) -> Result<(), String> {
        if !matches!(witness, DefmiWitness::Release) {
            return Err("an Aethel release carries no zkPI".into());
        }
        let evidence = &context.release.evidence;
        let hold = self
            .ledger
            .credit_holds
            .get(&id_key(&context.guarantee.backing.hold_id))
            .ok_or_else(|| "Aethel release guarantee hold is absent".to_string())?;
        if hold.status != "released"
            || hold.settlement_digest != evidence.settlement_digest
            || evidence.instruction_digest != evidence.settlement_digest
        {
            return Err("Aethel release is not bound to the released DeFMI guarantee hold".into());
        }
        Ok(())
    }

    fn verify_claim(
        &self,
        context: &ClaimContext<'_>,
        witness: &DefmiWitness,
    ) -> Result<(), String> {
        let DefmiWitness::FundedClaim(settlement) = witness else {
            return Err("claim requires the native cash draw from this transaction".into());
        };
        let instruction = &settlement.instruction;
        let request = context.claim;
        let funding = &settlement.funding;
        funding.validate(self.ledger)?;
        let draw = funding.draw.as_ref().ok_or("native cash did not move")?;
        if funding.hold != context.guarantee.backing.hold_id
            || funding.facility != context.guarantee.backing.facility_id
            || draw.paid != request.claim_amount_commitment
            || draw.recipient != request.recovery_recipient_commitment
            || draw.statement != request.evidence.settlement_digest
        {
            return Err(
                "cash payment differs from the claimed amount, destination or backing".into(),
            );
        }
        let guarantee = context.guarantee;
        let issuance = context.issuance;
        let series = context.series;
        let stream = context.stream;
        let evidence = &request.evidence;
        if instruction_wire_digest(instruction) != evidence.instruction_digest {
            return Err("Aethel claim evidence differs from its canonical zkPI wire".into());
        }
        let Some(relation_proof_digest) = evidence.proof_digest else {
            return Err("Aethel claim on DeFMI needs a relation proof digest".into());
        };
        let hold = self
            .ledger
            .credit_holds
            .get(&id_key(&guarantee.backing.hold_id))
            .ok_or_else(|| "Aethel claim guarantee hold is absent".to_string())?;
        let facility = self
            .ledger
            .credit_facilities
            .get(&id_key(&guarantee.backing.facility_id))
            .ok_or_else(|| "Aethel claim guarantee facility is absent".to_string())?;
        if hold.status != "consumed"
            || hold.settlement_digest != evidence.settlement_digest
            || hold.amount_commitment != guarantee.coverage_commitment
        {
            return Err(
                "Aethel claim differs from the native hold consumed by this transaction".into(),
            );
        }
        let account = self
            .ledger
            .accounts
            .get(&id_key(&request.recovery_recipient_commitment))
            .ok_or("missing native recovery account")?;
        if account.asset_id != facility.rail_asset_id {
            return Err("native guarantee recovery account uses another asset".into());
        }
        if !self.ledger.note_serials.values().any(|serial| {
            serial.asset_id == series.receivable_asset_id
                && serial.statement == evidence.settlement_digest
        }) {
            return Err(
                "Aethel claim settlement did not consume a note from the receivable series".into(),
            );
        }
        let zk = &instruction.context;
        if zk.operation != ReceivableOperation::ClaimGuarantee
            || zk.aethel_domain_id != series.aethel_domain_id
            || zk.request_id != issuance.request_id
            || zk.action_id != request.claim_id
            || zk.series_id != issuance.series_id
            || zk.stream_id != series.stream_id
            || zk.stream_state_version != stream.version
            || zk.before_stream_state_root != stream.root().map_err(|e| e.to_string())?
            || zk.after_stream_state_root != zk.before_stream_state_root
            || zk.eligible_commitment != stream.eligible_commitment
            || zk.before_pledged_commitment != stream.pledged_commitment
            || zk.after_pledged_commitment != stream.pledged_commitment
            || (!series.policy.allow_secondary_transfer
                && zk.receivable_note_id != issuance.receivable_reference)
            || zk.settlement_asset_id != stream.settlement_asset_id
            || zk.credit != credit_reference(context.credit)
            || zk.guarantee != guarantee_reference(Some(guarantee))
            || !zk.funding.is_absent()
            || zk.policy_digest != series.policy.claim_policy_digest
            || zk.relation_proof_digest != relation_proof_digest
            || zk.operation_nullifier != request.claim_id
            || zk.before_aethel_root != context.before_book_root
            || instruction
                .instruction
                .amount_commitment
                .compress()
                .to_bytes()
                != request.claim_amount_commitment
            || instruction
                .instruction
                .price_commitment
                .compress()
                .to_bytes()
                != request.claim_amount_commitment
            || instruction.instruction.payee_handle.compress().to_bytes()
                != request.recovery_recipient_commitment
        {
            return Err("Aethel guarantee claim and zkPI bindings differ".into());
        }
        Ok(())
    }
}
