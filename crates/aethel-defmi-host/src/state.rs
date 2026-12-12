//! Typed application state over DeFMI's opaque, committed application storage.

use std::ops::{Deref, DerefMut};

use aethel_core::AethelBook;
use aethel_dekyx::DeKyxQualification;
use defmi::facility::QuorumAuthorizer;
use defmi_avalanche_vm::state::State as LedgerState;
use serde::{de::DeserializeOwned, Serialize};

pub use defmi_avalanche_vm::state::{
    id_key, AssetRecord, CreditFacilityRecord, CreditHoldRecord, GuarantorRecord, NoteClaimRecord,
    NoteRecord, NoteSerialRecord, OpeningEnvelopeRecord, SettlementVerifierRecord,
    TransitionReceipt,
};

pub use crate::clearing_state::ClearingState;

const BOOK: &str = "aethel.book.v1";
const CLEARING: &str = "aethel.clearing.v1";
const SERVICING: &str = "aethel.servicing.v1";
const COLLATERAL: &str = "aethel.cash-collateral.v1";
const DEKYX: &str = "aethel.dekyx.v1";
const PQC: &str = "aethel.pqc.v1";

/// Ledger-persisted post-quantum owner keys, salted SHA-512 balance/coverage
/// commitments, funded guarantees, and servicing books for `PqcMode::On` deployments.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcLedgerState {
    /// Registered ML-DSA-65 owner verifying keys keyed by `id_key(&account_handle)`.
    pub owner_pq_keys: std::collections::BTreeMap<String, Vec<u8>>,
    /// Canonical salted SHA-512 balance commitments keyed by `id_key(&account_handle)`.
    pub account_balances: std::collections::BTreeMap<String, Vec<u8>>,
    /// Monotonic sequence numbers per PQC account keyed by `id_key(&account_handle)`.
    #[serde(default)]
    pub account_sequences: std::collections::BTreeMap<String, u64>,
    /// Canonical salted SHA-512 guarantee coverage commitments keyed by `id_key(&guarantee_id)`.
    pub guarantee_coverages: std::collections::BTreeMap<String, Vec<u8>>,
    /// Pure-PQC funded guarantees keyed by `id_key(&guarantee_id)`.
    #[serde(default)]
    pub funded_guarantees:
        std::collections::BTreeMap<String, crate::onchain_servicing::pqc::PqcFundedGuarantee>,
    /// Pure-PQC on-chain servicing books keyed by `id_key(&stream_id)`.
    #[serde(default)]
    pub servicing_books:
        std::collections::BTreeMap<String, crate::onchain_servicing::pqc::PqcCollectionBook>,
}

impl PqcLedgerState {
    pub fn is_empty(&self) -> bool {
        self.owner_pq_keys.is_empty()
            && self.account_balances.is_empty()
            && self.account_sequences.is_empty()
            && self.guarantee_coverages.is_empty()
            && self.funded_guarantees.is_empty()
            && self.servicing_books.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.owner_pq_keys.values().any(|pk| pk.is_empty()) {
            return Err("empty PQC owner public key in ledger state".into());
        }
        if self.account_balances.values().any(|c| c.len() != 64) {
            return Err("PQC account balance commitment must be 64 bytes".into());
        }
        if self.guarantee_coverages.values().any(|c| c.len() != 64) {
            return Err("PQC guarantee coverage commitment must be 64 bytes".into());
        }
        for fg in self.funded_guarantees.values() {
            if fg.coverage_commitment.len() != 64 {
                return Err("PQC funded guarantee coverage commitment must be 64 bytes".into());
            }
            if fg.settled_claim.as_ref().is_some_and(|c| c.len() != 64) {
                return Err("PQC settled claim commitment must be 64 bytes".into());
            }
            if fg.refunded && fg.settled_claim.is_some() {
                return Err("PQC funded guarantee cannot be both settled and refunded".into());
            }
        }
        for book in self.servicing_books.values() {
            for row in &book.installments {
                if row.due_commitment.len() != 64
                    || row.paid_commitment.len() != 64
                    || row.recovered_commitment.len() != 64
                {
                    return Err("PQC servicing installment commitment must be 64 bytes".into());
                }
            }
        }
        Ok(())
    }

    pub fn account_sequence(&self, handle: &[u8; 32]) -> u64 {
        self.account_sequences
            .get(&id_key(handle))
            .copied()
            .unwrap_or(0)
    }

    pub fn set_account_sequence(&mut self, handle: [u8; 32], seq: u64) {
        self.account_sequences.insert(id_key(&handle), seq);
    }

    pub fn register_owner_pq_key(&mut self, handle: [u8; 32], public_key: Vec<u8>) {
        self.owner_pq_keys.insert(id_key(&handle), public_key);
    }

    pub fn owner_pq_key(&self, handle: &[u8; 32]) -> Option<&[u8]> {
        self.owner_pq_keys.get(&id_key(handle)).map(Vec::as_slice)
    }

    pub fn set_account_balance(&mut self, handle: [u8; 32], commitment: [u8; 64]) {
        self.account_balances
            .insert(id_key(&handle), commitment.to_vec());
    }

    pub fn account_balance(&self, handle: &[u8; 32]) -> Result<[u8; 64], String> {
        let raw = self
            .account_balances
            .get(&id_key(handle))
            .ok_or("missing ledger-registered PQC account balance commitment")?;
        raw.as_slice()
            .try_into()
            .map_err(|_| "invalid ledger PQC account balance commitment length".to_owned())
    }

    pub fn set_guarantee_coverage(&mut self, guarantee_id: [u8; 32], commitment: [u8; 64]) {
        self.guarantee_coverages
            .insert(id_key(&guarantee_id), commitment.to_vec());
    }

    pub fn guarantee_coverage(&self, guarantee_id: &[u8; 32]) -> Result<[u8; 64], String> {
        let raw = self
            .guarantee_coverages
            .get(&id_key(guarantee_id))
            .ok_or("missing ledger-registered PQC guarantee coverage commitment")?;
        raw.as_slice()
            .try_into()
            .map_err(|_| "invalid ledger PQC guarantee coverage commitment length".to_owned())
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    ledger: LedgerState,
    pub aethel: AethelBook,
    pub collateral: std::collections::BTreeMap<String, crate::collateral::FundedGuarantee>,
    pub servicing: crate::onchain_servicing::OnchainServicing,
    pub deccp: Option<ClearingState>,
    /// DeKYX issuer directory and status lists: the qualification port's state.
    pub dekyx: DeKyxQualification,
    /// Post-quantum owner key registry and canonical SHA-512 commitments.
    pub pqc: PqcLedgerState,
}

impl Deref for State {
    type Target = LedgerState;
    fn deref(&self) -> &Self::Target {
        &self.ledger
    }
}

impl DerefMut for State {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ledger
    }
}

fn read<T: DeserializeOwned + Serialize>(
    ledger: &LedgerState,
    key: &str,
) -> Result<Option<T>, String> {
    let Some(bytes) = ledger.application_states.get(key) else {
        return Ok(None);
    };
    let value: T =
        serde_json::from_slice(bytes).map_err(|error| format!("invalid {key}: {error}"))?;
    if serde_json::to_vec(&value).map_err(|error| error.to_string())? != *bytes {
        return Err(format!("{key} is not canonically encoded"));
    }
    Ok(Some(value))
}

impl State {
    pub fn from_ledger(ledger: LedgerState) -> Result<Self, String> {
        if ledger.application_states.keys().any(|key| {
            key != BOOK
                && key != CLEARING
                && key != DEKYX
                && key != SERVICING
                && key != COLLATERAL
                && key != PQC
        }) {
            return Err("Aethel host cannot validate an unknown application namespace".into());
        }
        let deccp = read::<deccp_core::ClearingSnapshot>(&ledger, CLEARING)?
            .map(|snap| {
                ClearingState::from_snapshot_for_policy(
                    snap,
                    ledger.deployment_crypto_policy.as_ref(),
                )
                .map_err(|e| format!("DeCCP clearing state policy/restore error: {e}"))
            })
            .transpose()?;
        let state = Self {
            aethel: read(&ledger, BOOK)?.unwrap_or_default(),
            deccp,
            collateral: read(&ledger, COLLATERAL)?.unwrap_or_default(),
            servicing: read(&ledger, SERVICING)?.unwrap_or_default(),
            dekyx: read(&ledger, DEKYX)?.unwrap_or_default(),
            pqc: read(&ledger, PQC)?.unwrap_or_default(),
            ledger,
        };
        state.validate()?;
        // Empty books are omitted. Do not accept two encodings of one state.
        if state.clone().into_ledger()?.application_states != state.ledger.application_states {
            return Err("application state contains a noncanonical empty book".into());
        }
        Ok(state)
    }

    pub fn into_ledger(mut self) -> Result<LedgerState, String> {
        self.validate()?;
        self.ledger.application_states.remove(COLLATERAL);
        if !self.collateral.is_empty() {
            self.ledger.application_states.insert(
                COLLATERAL.into(),
                serde_json::to_vec(&self.collateral).map_err(|e| e.to_string())?,
            );
        }
        self.ledger.application_states.remove(BOOK);
        self.ledger.application_states.remove(CLEARING);
        self.ledger.application_states.remove(DEKYX);
        self.ledger.application_states.remove(SERVICING);
        self.ledger.application_states.remove(PQC);
        if !self.pqc.is_empty() {
            self.ledger.application_states.insert(
                PQC.into(),
                serde_json::to_vec(&self.pqc).map_err(|e| e.to_string())?,
            );
        }
        if self.servicing != Default::default() {
            self.ledger.application_states.insert(
                SERVICING.into(),
                serde_json::to_vec(&self.servicing).map_err(|e| e.to_string())?,
            );
        }
        if !self.dekyx.is_empty() {
            self.ledger.application_states.insert(
                DEKYX.into(),
                serde_json::to_vec(&self.dekyx).map_err(|error| error.to_string())?,
            );
        }
        if !self.aethel.is_empty() {
            self.ledger.application_states.insert(
                BOOK.into(),
                serde_json::to_vec(&self.aethel).map_err(|error| error.to_string())?,
            );
        }
        if let Some(clearing) = &self.deccp {
            self.ledger.application_states.insert(
                CLEARING.into(),
                serde_json::to_vec(clearing).map_err(|error| error.to_string())?,
            );
        }
        Ok(self.ledger)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.ledger.validate()?;
        self.pqc.validate()?;
        self.servicing.validate(self)?;
        let mut claims = std::collections::BTreeMap::new();
        for claim in self.aethel.guarantee_claims.values() {
            if self.collateral.contains_key(&id_key(&claim.guarantee_id))
                && claims.insert(claim.guarantee_id, claim).is_some()
            {
                return Err("funded guarantee has multiple claims".into());
            }
        }
        let mut destinations = std::collections::BTreeSet::new();
        for (id, cash) in &self.collateral {
            cash.recovery_slot.validate()?;
            if !destinations.insert(cash.recovery_slot.one_time) {
                return Err("guarantees share the same recovery note key".into());
            }
            match (
                cash.draw.as_ref().filter(|draw| draw.recipient != [0; 32]),
                cash.recovery_note,
            ) {
                (None, None) => {}
                (Some(draw), Some(id)) => {
                    let note = self
                        .notes
                        .get(&id_key(&id))
                        .ok_or("missing funded recovery note")?;
                    cash.verify_recovery_output(&note.output(id), draw.paid)?;
                }
                _ => return Err("guarantor receivable and funded cash payment disagree".into()),
            }
            let guarantee = self
                .aethel
                .guarantees
                .get(id)
                .ok_or("cash backing lacks a guarantee")?;
            if cash.hold != guarantee.backing.hold_id
                || cash.facility != guarantee.backing.facility_id
                || cash.coverage != guarantee.coverage_commitment
            {
                return Err("cash backing differs from the signed guarantee".into());
            }
            if let Some(draw) = &cash.draw {
                let clearing = self
                    .deccp
                    .as_ref()
                    .and_then(|c| c.book.confidential_guarantee_hold(&guarantee.guarantee_id))
                    .ok_or("native draw lacks its clearing hold")?;
                let expected = if draw.recipient == [0; 32] {
                    deccp_core::GuaranteeHoldStatus::Released
                } else {
                    deccp_core::GuaranteeHoldStatus::Consumed
                };
                if clearing.status != expected
                    || clearing.defmi_settlement_receipt != Some(draw.statement)
                {
                    return Err("cash draw and clearing receipt disagree".into());
                }
                if draw.recipient != [0; 32]
                    && !claims.get(&guarantee.guarantee_id).is_some_and(|claim| {
                        claim.claim_amount_commitment == draw.paid
                            && claim.recovery_recipient_commitment == draw.recipient
                            && claim.evidence.settlement_digest == draw.statement
                    })
                {
                    return Err("native cash payment lacks its Aethel recovery entry".into());
                }
            }
            cash.validate(self)?;
        }
        self.aethel.validate().map_err(|error| error.to_string())?;
        if let Some(clearing) = &self.deccp {
            clearing
                .book
                .validate()
                .map_err(|error| error.to_string())?;
            deccp_core::ClearingBook::restore_authenticated_for_policy(
                clearing.book.snapshot(),
                self.ledger.deployment_crypto_policy.as_ref(),
            )
            .map_err(|error| format!("DeCCP clearing book policy mismatch: {error}"))?;
        }
        Ok(())
    }

    /// Disjoint borrows: the ledger the rail reads, the book the execution
    /// mutates, and the two adapter states beside it.
    pub fn split(
        &mut self,
    ) -> (
        &LedgerState,
        &mut AethelBook,
        &mut Option<ClearingState>,
        &mut DeKyxQualification,
    ) {
        (
            &self.ledger,
            &mut self.aethel,
            &mut self.deccp,
            &mut self.dekyx,
        )
    }

    pub fn root(&self) -> [u8; 32] {
        self.clone()
            .into_ledger()
            .expect("validated application state serializes")
            .root()
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        self.clone().into_ledger()?.encode()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Self::from_ledger(LedgerState::decode(bytes)?)
    }

    pub fn apply(
        &mut self,
        bytes: &[u8],
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
    ) -> Result<TransitionReceipt, String> {
        let mut next = self.clone().into_ledger()?;
        let receipt =
            next.apply_with_application(bytes, authorizer, timestamp, &crate::AethelRuntime)?;
        *self = Self::from_ledger(next)?;
        Ok(receipt)
    }
}
