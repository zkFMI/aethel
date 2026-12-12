//! Consensus repayment terms, collection accounts and confidential shortfall proofs.
use std::collections::{BTreeMap, BTreeSet};

use aethel_types::{
    digest, id_key, signed_time_has_arrived, valid_time, Commitment, Identifier, MAX_UNIX_TIME,
    ZERO,
};
use curve25519_dalek::ristretto::CompressedRistretto;
use defmi::facility::SettlementOrder;
use serde::{Deserialize, Serialize};

use crate::state::State;

mod claim_limit;
pub mod pqc;
mod proof;
pub use claim_limit::{prove_claim_limit, verify_claim_limit, ClaimLimitProof, ClaimLimitWitness};
use proof::{add, subtract};
pub use proof::{
    pqc_amount_context, prove_amount, prove_amount_pqc, prove_funding_difference_pqc,
    verify_amount, verify_amount_for_policy, verify_amount_pqc, verify_funding_difference_pqc,
    AmountPurpose,
};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Installment {
    pub due_at: u64,
    /// A fresh collection account dedicated to this installment.
    pub collection_handle: Identifier,
    pub due_commitment: Commitment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionTerms {
    pub stream_id: Identifier,
    pub commercial_terms_digest: Commitment,
    /// The contractual creditor's registered signing identity for posted receipts.
    pub creditor_provider: Identifier,
    pub installments: Vec<Installment>,
    pub grace_seconds: u64,
    pub cure_seconds: u64,
    pub default_after_missed: u32,
}

impl CollectionTerms {
    /// Commit this value as the immutable stream termsDigest at origination.
    pub fn digest(&self) -> Result<Commitment, String> {
        if [
            self.stream_id,
            self.commercial_terms_digest,
            self.creditor_provider,
        ]
        .contains(&ZERO)
            || self.default_after_missed == 0
            || self.default_after_missed as usize > self.installments.len()
            || self.grace_seconds > MAX_UNIX_TIME
            || self.cure_seconds > MAX_UNIX_TIME
        {
            return Err("invalid on-chain collection terms".into());
        }
        let mut handles = BTreeSet::new();
        let mut previous = 0;
        for row in &self.installments {
            if !valid_time(row.due_at)
                || row.due_at <= previous
                || row.collection_handle == ZERO
                || !handles.insert(row.collection_handle)
                || CompressedRistretto(row.due_commitment)
                    .decompress()
                    .is_none()
                || row
                    .due_at
                    .checked_add(self.grace_seconds)
                    .and_then(|t| t.checked_add(self.cure_seconds))
                    .is_none_or(|t| !valid_time(t))
            {
                return Err("invalid or repeated collection installment".into());
            }
            previous = row.due_at;
        }
        hash(b"AETHEL:COLLECTION-TERMS:v1", self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionCursor {
    pub sequence: u64,
    pub balance: Commitment,
    /// Sum of all proven native credits and creditor-posted receipts; withdrawals do not reduce it.
    pub paid: Commitment,
    /// Coverage already allocated by accepted guarantee claims.
    pub recovered: Commitment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectionBook {
    pub terms: CollectionTerms,
    pub cursors: Vec<CollectionCursor>,
    pub assessment: Option<Assessment>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OnchainServicing {
    pub required: bool,
    pub books: BTreeMap<String, CollectionBook>,
    /// Stable external source IDs can fund one installment once.
    pub posted_sources: BTreeSet<Commitment>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Assessment {
    pub evaluated_at: u64,
    pub missed: Vec<u64>,
    pub event_digest: Commitment,
    pub reason_digest: Commitment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShortfallProof {
    pub installment: u64,
    /// A 64-bit Bulletproof of arrears minus one.
    pub proof: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreditorReceipt {
    pub stream_id: Identifier,
    pub installment: u64,
    pub source_id: Commitment,
    pub amount: Commitment,
}

impl CreditorReceipt {
    pub fn statement(&self, terms: Commitment) -> Result<Commitment, String> {
        hash(b"AETHEL:CREDITOR-POSTED-RECEIPT:v1", &(terms, self))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ServicingAction {
    Activate,
    Register {
        terms: CollectionTerms,
        due_proofs: Vec<Vec<u8>>,
    },
    Movement {
        stream: Identifier,
        installment: u64,
        order: SettlementOrder,
        credit: bool,
        proof: Vec<u8>,
    },
    Post {
        receipt: CreditorReceipt,
        signature: Vec<u8>,
        proof: Vec<u8>,
    },
    Assess {
        stream: Identifier,
        evaluated_at: u64,
        shortfalls: Vec<ShortfallProof>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServicingCommand {
    pub operation_id: Identifier,
    pub action: ServicingAction,
}

impl ServicingCommand {
    pub fn statement(&self) -> Result<Commitment, String> {
        hash(b"AETHEL:ONCHAIN-SERVICING-COMMAND:v1", self)
    }
}

fn hash<T: Serialize>(domain: &[u8], data: &T) -> Result<Commitment, String> {
    digest(domain, data).map_err(|e| e.to_string())
}

fn position(sequence: u64) -> Result<usize, String> {
    sequence
        .checked_sub(1)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| "invalid installment sequence".into())
}

impl CollectionBook {
    fn row(&self, sequence: u64) -> Result<(&Installment, &CollectionCursor), String> {
        let i = position(sequence)?;
        self.terms
            .installments
            .get(i)
            .zip(self.cursors.get(i))
            .ok_or_else(|| "unknown repayment installment".into())
    }

    fn assessment_at(&self, state: &State, missed: &[u64], at: u64) -> Result<Assessment, String> {
        if !valid_time(at)
            || missed.len() < self.terms.default_after_missed as usize
            || missed.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("insufficient distinct missed installments".into());
        }
        let mut observations = Vec::with_capacity(missed.len());
        for &sequence in missed {
            let (row, cursor) = self.row(sequence)?;
            let account = state
                .accounts
                .get(&id_key(&row.collection_handle))
                .ok_or("unknown collection account")?;
            if account.sequence != cursor.sequence || account.commitment != cursor.balance {
                return Err("on-chain collection account has unreconciled movements".into());
            }
            let grace_end = row.due_at + self.terms.grace_seconds;
            if at <= grace_end
                || (observations.is_empty() && at < grace_end + self.terms.cure_seconds)
            {
                return Err("repayment grace or cure window is still open".into());
            }
            observations.push((sequence, cursor));
        }
        let terms = self.terms.digest()?;
        Ok(Assessment {
            evaluated_at: at,
            missed: missed.to_vec(),
            event_digest: hash(b"AETHEL:ONCHAIN-SHORTFALL:v1", &(terms, at, &observations))?,
            reason_digest: hash(b"AETHEL:ONCHAIN-DEFAULT-REASON:v1", &(terms, missed))?,
        })
    }
}

/// One portion of the guarantee payment. Blinding factors across the allocations
/// must add to the opening of the claim amount commitment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimAllocation {
    pub installment: u64,
    pub amount: Commitment,
    pub amount_proof: Vec<u8>,
    pub remainder_proof: Vec<u8>,
}

impl CollectionBook {
    /// Policy-enforcing claim allocation: refuses classical Bulletproofs under `PqcMode::On`.
    pub(crate) fn allocate_claim_for_policy(
        &mut self,
        policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
        claim: &aethel_core::GuaranteeClaim,
        allocations: &[ClaimAllocation],
        total_limit_commitment: Commitment,
        unused_limit_commitment: Commitment,
        limit_proof: &ClaimLimitProof,
    ) -> Result<Commitment, String> {
        if let Some(active) = policy {
            active
                .require_proof_security(zkfmi_crypto::mode::ProofSecurity::Classical)
                .map_err(|_| {
                    "PqcMode::On refuses classical Bulletproof claim allocations".to_owned()
                })?;
        }
        self.allocate_claim(
            claim,
            allocations,
            total_limit_commitment,
            unused_limit_commitment,
            limit_proof,
        )
    }

    /// Reserve recovery against each proven installment. The caller commits
    /// these changes in the same candidate state as the accepted guarantee.
    pub(crate) fn allocate_claim(
        &mut self,
        claim: &aethel_core::GuaranteeClaim,
        allocations: &[ClaimAllocation],
        total_limit_commitment: Commitment,
        unused_limit_commitment: Commitment,
        limit_proof: &ClaimLimitProof,
    ) -> Result<Commitment, String> {
        let assessment = self
            .assessment
            .as_ref()
            .ok_or("missing default assessment")?;
        let event = assessment.event_digest;
        let statement = claim.statement().map_err(|e| e.to_string())?;
        if allocations.len() != assessment.missed.len()
            || allocations.is_empty()
            || allocations
                .windows(2)
                .any(|p| p[0].installment >= p[1].installment)
        {
            return Err("claim allocations must name increasing distinct installments".into());
        }
        let mut total = ZERO;
        let mut updated = Vec::with_capacity(allocations.len());
        let mut total_remaining = ZERO;
        for (entry, expected_sequence) in allocations.iter().zip(&assessment.missed) {
            let sequence = entry.installment;
            if sequence != *expected_sequence {
                return Err(
                    "claim allocations must cover every assessed missed installment in order"
                        .into(),
                );
            }
            let (row, cursor) = self.row(sequence)?;
            verify_amount(
                AmountPurpose::ClaimAllocation {
                    claim: statement,
                    event,
                    installment: sequence,
                },
                entry.amount,
                &entry.amount_proof,
            )?;
            let recovered = add(cursor.recovered, entry.amount)?;
            let remaining = subtract(subtract(row.due_commitment, cursor.paid)?, recovered)?;
            verify_amount(
                AmountPurpose::ClaimRemainder {
                    claim: statement,
                    event,
                    installment: sequence,
                },
                remaining,
                &entry.remainder_proof,
            )?;
            total_remaining = add(total_remaining, remaining)?;
            total = add(total, entry.amount)?;
            updated.push((position(sequence)?, recovered));
        }
        if total != claim.claim_amount_commitment {
            return Err("installment allocations differ from the settled claim amount".into());
        }
        verify_claim_limit(
            statement,
            event,
            claim.claim_amount_commitment,
            total_limit_commitment,
            unused_limit_commitment,
            total_remaining,
            limit_proof,
        )?;
        for (index, recovered) in updated {
            self.cursors[index].recovered = recovered;
        }
        Ok(total_remaining)
    }
}

impl OnchainServicing {
    pub fn current_assessment<'a>(
        &'a self,
        state: &State,
        stream: Identifier,
    ) -> Result<Option<&'a Assessment>, String> {
        let Some(book) = self.books.get(&id_key(&stream)) else {
            return if self.required {
                Err("stream lacks registered on-chain repayment terms".into())
            } else {
                Ok(None)
            };
        };
        let assessment = book
            .assessment
            .as_ref()
            .ok_or("stream lacks a proven on-chain shortfall")?;
        if book.assessment_at(state, &assessment.missed, assessment.evaluated_at)? != *assessment {
            return Err("repayment state has changed since the shortfall was proven".into());
        }
        Ok(Some(assessment))
    }

    pub(crate) fn snapshot(
        &self,
        state: &State,
        stream: Identifier,
    ) -> Result<serde_json::Value, String> {
        let Some(book) = self.books.get(&id_key(&stream)) else {
            return Ok(serde_json::json!({"required":self.required, "book":null}));
        };
        let movements_pending = book
            .terms
            .installments
            .iter()
            .zip(&book.cursors)
            .map(|(term, cursor)| {
                let account = state
                    .accounts
                    .get(&id_key(&term.collection_handle))
                    .ok_or("missing collection account")?;
                Ok(account.sequence != cursor.sequence || account.commitment != cursor.balance)
            })
            .collect::<Result<Vec<_>, String>>()?;
        let current = book.assessment.as_ref().filter(|a| {
            book.assessment_at(state, &a.missed, a.evaluated_at)
                .as_ref()
                == Ok(*a)
        });
        Ok(serde_json::json!({"required":self.required, "book":{
            "terms":book.terms, "cursors":book.cursors, "movementsPending":movements_pending,
            "currentAssessment":current
        }}))
    }

    pub(crate) fn validate(&self, state: &State) -> Result<(), String> {
        // Protocol-owned collateral accounts cannot be enrolled as repayment accounts.
        let mut seen: BTreeSet<_> = state
            .collateral
            .values()
            .map(|cash| cash.escrow())
            .collect();
        if self.posted_sources.contains(&ZERO) {
            return Err("invalid posted receipt source".into());
        }
        for (key, book) in &self.books {
            let stream = state
                .aethel
                .stream(&book.terms.stream_id)
                .map_err(|e| e.to_string())?;
            if key != &id_key(&book.terms.stream_id)
                || stream.state.terms_digest != book.terms.digest()?
                || book.cursors.len() != book.terms.installments.len()
            {
                return Err("inconsistent on-chain collection book".into());
            }
            for (row, cursor) in book.terms.installments.iter().zip(&book.cursors) {
                let account = state
                    .accounts
                    .get(&id_key(&row.collection_handle))
                    .ok_or("missing collection account")?;
                if !seen.insert(row.collection_handle)
                    || account.asset_id != stream.state.settlement_asset_id
                    || cursor.sequence > account.sequence
                    || (cursor.sequence == account.sequence && cursor.balance != account.commitment)
                    || CompressedRistretto(cursor.recovered).decompress().is_none()
                    || CompressedRistretto(cursor.paid).decompress().is_none()
                    || CompressedRistretto(cursor.balance).decompress().is_none()
                {
                    return Err("inconsistent collection cursor".into());
                }
            }
        }
        Ok(())
    }
}

pub(crate) fn apply(state: &mut State, action: ServicingAction, now: u64) -> Result<(), String> {
    match action {
        ServicingAction::Activate => {
            if state.servicing.required {
                return Err("on-chain servicing is already required".into());
            }
            state.servicing.required = true;
        }
        ServicingAction::Register { terms, due_proofs } => {
            let digest = terms.digest()?;
            let stream = state
                .aethel
                .stream(&terms.stream_id)
                .map_err(|e| e.to_string())?;
            if stream.state.terms_digest != digest
                || state
                    .servicing
                    .books
                    .contains_key(&id_key(&terms.stream_id))
                || terms.installments.len() != due_proofs.len()
                || now >= terms.installments[0].due_at
            {
                return Err(
                    "schedule differs from the originating contract, is late or already exists"
                        .into(),
                );
            }
            state
                .aethel
                .provider(&terms.creditor_provider)
                .map_err(|e| e.to_string())?;
            let mut cursors = Vec::with_capacity(due_proofs.len());
            for (index, (row, proof)) in terms.installments.iter().zip(due_proofs).enumerate() {
                let account = state
                    .accounts
                    .get(&id_key(&row.collection_handle))
                    .ok_or("missing collection account")?;
                if account.sequence != 0 || account.asset_id != stream.state.settlement_asset_id {
                    return Err("collection requires a fresh account in the contract asset".into());
                }
                verify_amount_for_policy(
                    state.deployment_crypto_policy.as_ref(),
                    AmountPurpose::Due {
                        terms: digest,
                        installment: index as u64 + 1,
                    },
                    row.due_commitment,
                    &proof,
                )?;
                cursors.push(CollectionCursor {
                    sequence: 0,
                    balance: account.commitment,
                    paid: ZERO,
                    recovered: ZERO,
                });
            }
            state.servicing.books.insert(
                id_key(&terms.stream_id),
                CollectionBook {
                    terms,
                    cursors,
                    assessment: None,
                },
            );
        }
        ServicingAction::Movement {
            stream,
            installment,
            order,
            credit,
            proof,
        } => {
            let statement = order.statement()?;
            if state.operations.get(&id_key(&order.operation_id)) != Some(&statement)
                || !state
                    .nullifiers
                    .get(&id_key(&order.nullifier))
                    .is_some_and(|n| n.statement == statement)
            {
                return Err("collection movement lacks a canonical settled order".into());
            }
            let book = state
                .servicing
                .books
                .get(&id_key(&stream))
                .ok_or("unregistered collection contract")?;
            let (row, cursor) = book.row(installment)?;
            let mut matching = order
                .legs
                .iter()
                .filter(|l| l.handle == row.collection_handle);
            let leg = matching
                .next()
                .ok_or("settlement did not move the collection account")?;
            if matching.next().is_some()
                || leg.before_sequence != cursor.sequence
                || leg.before_commitment != cursor.balance
                || state
                    .accounts
                    .get(&id_key(&leg.handle))
                    .is_none_or(|a| a.asset_id != leg.asset_id || a.sequence <= cursor.sequence)
            {
                return Err("collection movement is not the next settled account change".into());
            }
            let delta = if credit {
                subtract(leg.after_commitment, leg.before_commitment)?
            } else {
                subtract(leg.before_commitment, leg.after_commitment)?
            };
            verify_amount_for_policy(
                state.deployment_crypto_policy.as_ref(),
                AmountPurpose::Movement {
                    terms: book.terms.digest()?,
                    installment,
                    order: statement,
                    credit,
                },
                delta,
                &proof,
            )?;
            let next = CollectionCursor {
                sequence: cursor
                    .sequence
                    .checked_add(1)
                    .ok_or("collection sequence overflow")?,
                balance: leg.after_commitment,
                recovered: cursor.recovered,
                paid: if credit {
                    add(cursor.paid, delta)?
                } else {
                    cursor.paid
                },
            };
            state
                .servicing
                .books
                .get_mut(&id_key(&stream))
                .unwrap()
                .cursors[position(installment)?] = next;
        }
        ServicingAction::Post {
            receipt,
            signature,
            proof,
        } => {
            let key = id_key(&receipt.stream_id);
            let book = state
                .servicing
                .books
                .get(&key)
                .ok_or("unregistered collection contract")?;
            let source = hash(
                b"AETHEL:CREDITOR-RECEIPT-SOURCE:v1",
                &(book.terms.creditor_provider, receipt.source_id),
            )?;
            if receipt.source_id == ZERO || state.servicing.posted_sources.contains(&source) {
                return Err("creditor receipt source is empty or already posted".into());
            }
            let (_, cursor) = book.row(receipt.installment)?;
            let statement = receipt.statement(book.terms.digest()?)?;
            crate::execution::current_provider(state, book.terms.creditor_provider, now)?
                .verify_new_signature(&statement, &signature, now)
                .map_err(|e| e.to_string())?;
            verify_amount_for_policy(
                state.deployment_crypto_policy.as_ref(),
                AmountPurpose::CreditorReceipt { statement },
                receipt.amount,
                &proof,
            )?;
            let paid = add(cursor.paid, receipt.amount)?;
            state.servicing.books.get_mut(&key).unwrap().cursors[position(receipt.installment)?]
                .paid = paid;
            state.servicing.posted_sources.insert(source);
        }
        ServicingAction::Assess {
            stream,
            evaluated_at,
            shortfalls,
        } => {
            if !signed_time_has_arrived(evaluated_at, now) {
                return Err("shortfall evaluation time is unset or in the future".into());
            }
            let key = id_key(&stream);
            let book = state
                .servicing
                .books
                .get(&key)
                .ok_or("unregistered collection contract")?;
            let missed = shortfalls.iter().map(|p| p.installment).collect::<Vec<_>>();
            let assessment = book.assessment_at(state, &missed, evaluated_at)?;
            for witness in shortfalls {
                let (row, cursor) = book.row(witness.installment)?;
                let remaining = proof::shortfall_minus_one(row.due_commitment, cursor.paid)?;
                verify_amount_for_policy(
                    state.deployment_crypto_policy.as_ref(),
                    AmountPurpose::Shortfall {
                        terms: book.terms.digest()?,
                        installment: witness.installment,
                        evaluated_at,
                        paid: cursor.paid,
                    },
                    remaining,
                    &witness.proof,
                )?;
            }
            state.servicing.books.get_mut(&key).unwrap().assessment = Some(assessment);
        }
    }
    Ok(())
}

#[cfg(test)]
mod movement_tests;
#[cfg(test)]
mod tests;
