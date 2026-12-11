//! Cash-backed guarantees on the DeFMI ledger. The source authorizes the
//! initial lock. A later claim needs the holder's note proof and the current
//! on-chain shortfall, without a fresh signature from the guarantor.
use aethel_core::GuaranteeClaim;
use aethel_types::Commitment;
use defmi_avalanche_vm::application_note::ReceivableSpend;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn digest<T: Serialize>(domain: &[u8], value: &T) -> Result<Commitment, String> {
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update(serde_json::to_vec(value).map_err(|e| e.to_string())?)
        .finalize()
        .into())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeFunding {
    pub operation_id: Commitment,
    pub guarantee_id: Commitment,
    pub source_handle: Commitment,
    pub source_sequence: u64,
    pub source_before: Commitment,
    pub recovery_slot: defmi::notes::RecoverySlot,
}

/// The first receivable output is the guarantor's subrogated share. The
/// funding signatures commit to its one-use destination before any default.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FundedGuarantee {
    pub cash: defmi_avalanche_vm::application_cash::FundedHold,
    pub recovery_slot: defmi::notes::RecoverySlot,
    pub recovery_note: Option<Commitment>,
}

impl std::ops::Deref for FundedGuarantee {
    type Target = defmi_avalanche_vm::application_cash::FundedHold;
    fn deref(&self) -> &Self::Target {
        &self.cash
    }
}

impl FundedGuarantee {
    pub(crate) fn verify_recovery_output(
        &self,
        note: &defmi::note_chain::NoteOutput,
        paid: Commitment,
    ) -> Result<(), String> {
        if note.one_time != self.recovery_slot.one_time
            || note.ephemeral != self.recovery_slot.ephemeral
            || note.value_commitment != paid
            || !matches!(
                note.encrypted_opening,
                defmi::notes::NoteOpening::Recipient(_)
            )
        {
            return Err(
                "recovery note must deliver the exact draw to the funded guarantor destination"
                    .into(),
            );
        }
        Ok(())
    }
}

impl GuaranteeFunding {
    pub fn statement(&self) -> Result<Commitment, String> {
        digest(b"AETHEL:GUARANTEE-FUNDING:v1", self)
    }
    /// The owner's consent cannot be reused on another parent or contract.
    pub fn owner_message(
        &self,
        parent: Commitment,
        coverage: Commitment,
        hold: Commitment,
    ) -> Result<Commitment, String> {
        digest(
            b"AETHEL:CASH-OWNER-CONSENT:v1",
            &(self.statement()?, parent, coverage, hold),
        )
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeRefund {
    pub operation_id: Commitment,
    pub guarantee_id: Commitment,
}
impl GuaranteeRefund {
    pub fn statement(&self) -> Result<Commitment, String> {
        digest(b"AETHEL:EXPIRED-FUNDING:v1", self)
    }
}

/// All economic identities and amounts are committed before building the note
/// spend, the receivable zkPI, and finally the signed outer envelope.
pub fn claim_intent(claim: &GuaranteeClaim) -> Result<Commitment, String> {
    digest(
        b"AETHEL:NATIVE-GUARANTEE-INTENT:v1",
        &(
            claim.operation_id,
            claim.claim_id,
            claim.guarantee_id,
            claim.issuance_id,
            claim.default_attestation_id,
            claim.claim_amount_commitment,
            claim.recovery_recipient_commitment,
            claim.claimed_at,
            claim.evidence.rail_id,
        ),
    )
}
pub fn settlement_digest(
    intent: Commitment,
    spend: &ReceivableSpend,
) -> Result<Commitment, String> {
    digest(b"AETHEL:NATIVE-GUARANTEE-DRAW:v1", &(intent, spend))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeSettlement {
    pub spend: ReceivableSpend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub successor_face: Option<SuccessorFace>,
    /// Repaid or already recovered installments outside the default assessment.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub other_covered: Vec<CoveredInstallment>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoveredInstallment {
    pub installment: u64,
    pub proof: Vec<u8>,
}

/// Registration of a genuine cash note as deCCP capital or a member's default
/// fund. Ownership and conservation use the same native note verifier as claims.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CashLock {
    pub operation_id: Commitment,
    pub asset_id: Commitment,
    pub input_note: Commitment,
    pub participant_id: Option<Commitment>,
    pub deadline: u64,
}
pub fn cash_lock_intent(request: &CashLock) -> Result<Commitment, String> {
    digest(b"AETHEL:CLEARING-CASH-LOCK:v1", request)
}
impl CashLock {
    pub fn statement(&self, spend: &ReceivableSpend) -> Result<Commitment, String> {
        digest(
            b"AETHEL:CLEARING-CASH-SPEND:v1",
            &(cash_lock_intent(self)?, spend),
        )
    }
}

/// A transfer can reblind the face value of a whole receivable. The private
/// opening difference proves equality without disclosing either blinding.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SuccessorFace {
    pub assignments: Vec<crate::note_assignment::NoteAssignment>,
    pub announcement: Commitment,
    pub response: Commitment,
}

impl SuccessorFace {
    fn transcript(
        intent: Commitment,
        original: Commitment,
        current: Commitment,
    ) -> merlin::Transcript {
        let mut t = merlin::Transcript::new(b"AETHEL:GUARANTEED-RECEIVABLE-SUCCESSOR:v1");
        t.append_message(b"intent", &intent);
        t.append_message(b"issued-note", &original);
        t.append_message(b"held-note", &current);
        t
    }
    pub fn prove(
        intent: Commitment,
        notes: [Commitment; 2],
        values: [Commitment; 2],
        blinding_difference: curve25519_dalek::scalar::Scalar,
        assignments: Vec<crate::note_assignment::NoteAssignment>,
    ) -> Result<Self, String> {
        let key = zkfmi_zk::Pedersen::new(b"qomm:defmi:v1");
        let difference = defmi_avalanche_vm::application_cash::difference(values[1], values[0])?;
        let point = curve25519_dalek::ristretto::CompressedRistretto(difference)
            .decompress()
            .ok_or("invalid face value")?;
        if point != key.h * blinding_difference {
            return Err("successor face does not match the issuance".into());
        }
        let proof = zkfmi_zk::sigma::prove_zero_opening(
            &key,
            &mut Self::transcript(intent, notes[0], notes[1]),
            &point,
            &blinding_difference,
            &mut rand_core::OsRng,
        );
        Ok(Self {
            assignments,
            announcement: proof.t.compress().to_bytes(),
            response: proof.z_blinding.to_bytes(),
        })
    }
    pub(crate) fn verify(
        &self,
        intent: Commitment,
        notes: [Commitment; 2],
        values: [Commitment; 2],
    ) -> Result<(), String> {
        use curve25519_dalek::{ristretto::CompressedRistretto, scalar::Scalar};
        let delta = defmi_avalanche_vm::application_cash::difference(values[1], values[0])?;
        let point = CompressedRistretto(delta)
            .decompress()
            .ok_or("invalid face difference")?;
        let proof = zkfmi_zk::sigma::OpeningProof {
            t: CompressedRistretto(self.announcement)
                .decompress()
                .ok_or("invalid successor announcement")?,
            z_value: Scalar::ZERO,
            z_blinding: Option::<Scalar>::from(Scalar::from_canonical_bytes(self.response))
                .ok_or("invalid successor response")?,
        };
        if !zkfmi_zk::sigma::verify_zero_opening(
            &zkfmi_zk::Pedersen::new(b"qomm:defmi:v1"),
            &mut Self::transcript(intent, notes[0], notes[1]),
            &point,
            &proof,
        ) {
            return Err("successor note does not carry the issued face value".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod successor_tests;
