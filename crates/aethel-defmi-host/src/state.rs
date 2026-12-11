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

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct State {
    ledger: LedgerState,
    pub aethel: AethelBook,
    pub collateral: std::collections::BTreeMap<String, crate::collateral::FundedGuarantee>,
    pub servicing: crate::onchain_servicing::OnchainServicing,
    pub deccp: Option<ClearingState>,
    /// DeKYX issuer directory and status lists: the qualification port's state.
    pub dekyx: DeKyxQualification,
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
            key != BOOK && key != CLEARING && key != DEKYX && key != SERVICING && key != COLLATERAL
        }) {
            return Err("Aethel host cannot validate an unknown application namespace".into());
        }
        let state = Self {
            aethel: read(&ledger, BOOK)?.unwrap_or_default(),
            deccp: read(&ledger, CLEARING)?,
            collateral: read(&ledger, COLLATERAL)?.unwrap_or_default(),
            servicing: read(&ledger, SERVICING)?.unwrap_or_default(),
            dekyx: read(&ledger, DEKYX)?.unwrap_or_default(),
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
