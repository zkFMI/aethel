//! Aethel owns the application runtime; DeFMI owns the generic ledger and VM.
//! Instantiate `vm()` only for an Aethel host. The default DeFMI binary has no
//! dependency on this crate, no Aethel methods and no Aethel state decoder.

use std::sync::Arc;

use defmi::facility::QuorumAuthorizer;
use defmi_avalanche_vm::{application::ApplicationRuntime, state::State as LedgerState, QommVm};
use serde_json::{Map, Value};

mod clearing_state;
pub mod collateral;
pub mod evm_rail;
mod execution;
pub mod incoming_payment;
mod methods;
pub mod note_assignment;
pub mod onchain_servicing;
pub mod outbox;
pub mod rail;
pub mod servicing_payment;
pub mod state;
pub mod transaction;

pub use methods::METHODS;
pub use rail::{defmi_rail_id, DefmiRail, DefmiWitness};

pub const APPLICATION_ID: &str = "aethel.v1";

/// Result of a stateless synchronous preflight dry-run against an accepted
/// DeFMI ledger snapshot without mutating canonical state or entering gossip.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreflightOutcome {
    pub statement: [u8; 32],
    pub before_root: [u8; 32],
    pub after_root: [u8; 32],
    pub aethel_book_root: [u8; 32],
}

#[derive(Default)]
pub struct AethelRuntime;

impl AethelRuntime {
    /// Synchronously validates and dry-runs an `aethel.v1` application command
    /// against a cloned ledger state using the EXACT same VM pipeline
    /// (`State::apply_with_application`, including `authorizer.at(timestamp)`,
    /// PQC policy gates, and `validate_transition`), returning predicted
    /// post-state roots in milliseconds without mutating `ledger`.
    pub fn preflight(
        &self,
        ledger: &LedgerState,
        params: &Map<String, Value>,
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
    ) -> Result<PreflightOutcome, String> {
        let before_root = ledger.root();
        let envelope = crate::transaction::TransactionEnvelope::new(
            "defmivm.issueApplication",
            Value::Object(params.clone()),
        )?;
        let tx_bytes = envelope.encode()?;
        let mut candidate = ledger.clone();
        let receipt = candidate.apply_with_application(&tx_bytes, authorizer, timestamp, self)?;
        let decoded = state::State::from_ledger(candidate.clone())?;
        let aethel_book_root = decoded.aethel.root().map_err(|e| e.to_string())?;
        Ok(PreflightOutcome {
            statement: receipt.statement,
            before_root,
            after_root: candidate.root(),
            aethel_book_root,
        })
    }
}

impl ApplicationRuntime for AethelRuntime {
    fn requires_accepted_state_admission(&self) -> bool {
        true
    }

    fn validate_state(&self, ledger: &LedgerState) -> Result<(), String> {
        state::State::from_ledger(ledger.clone()).map(|_| ())
    }

    fn validate_transition(&self, before: &LedgerState, after: &LedgerState) -> Result<(), String> {
        if before.credit_holds == after.credit_holds {
            return Ok(());
        }
        // Preserve historical roots. On the first spend of any offered or
        // bound guarantee, even a pre-upgrade one, require its atomic cash draw.
        let was_consumed = |id: &String| {
            before
                .credit_holds
                .get(id)
                .is_some_and(|h| h.status == "active")
                && after
                    .credit_holds
                    .get(id)
                    .is_some_and(|h| h.status == "consumed")
        };
        if !after.credit_holds.keys().any(was_consumed) {
            return Ok(());
        }
        let old = state::State::from_ledger(before.clone())?;
        let new = state::State::from_ledger(after.clone())?;
        for (id, guarantee) in &old.aethel.guarantees {
            if matches!(
                guarantee.status,
                aethel_core::GuaranteeStatus::Available | aethel_core::GuaranteeStatus::Bound
            ) && was_consumed(&state::id_key(&guarantee.backing.hold_id))
                && new
                    .collateral
                    .get(id)
                    .and_then(|cash| cash.draw.as_ref())
                    .is_none_or(|draw| draw.recipient == [0; 32])
            {
                return Err("Aethel guarantee collateral requires an atomic on-chain claim".into());
            }
        }
        Ok(())
    }

    fn query(&self, ledger: &LedgerState, params: &Map<String, Value>) -> Result<Value, String> {
        if params.get("application").and_then(Value::as_str) != Some(APPLICATION_ID) {
            return Err("unknown Aethel application".into());
        }
        let state = state::State::from_ledger(ledger.clone())?;
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .ok_or("missing Aethel query")?;
        let field = match method {
            "servicing" | "streamHead" => "streamID",
            "guaranteeFunding" => "guaranteeID",
            _ => return Err("unknown Aethel public query".into()),
        };
        defmi_avalanche_vm::application::require_keys(params, &["application", "method", field])?;
        let id: [u8; 32] = hex::decode(
            params[field]
                .as_str()
                .ok_or("expected hexadecimal identifier")?,
        )
        .map_err(|_| "invalid hexadecimal identifier")?
        .try_into()
        .map_err(|_| "identifier must be 32 bytes")?;
        if method == "servicing" {
            return state.servicing.snapshot(&state, id);
        }
        if method == "streamHead" {
            let stream = state
                .aethel
                .streams
                .get(&state::id_key(&id))
                .map(|r| &r.state);
            let stream_root = stream
                .map(|s| s.root())
                .transpose()
                .map_err(|e| e.to_string())?;
            return Ok(
                serde_json::json!({"bookRoot":hex::encode(state.aethel.root().map_err(|e|e.to_string())?),
                "streamRoot":stream_root.map(hex::encode),"stream":stream}),
            );
        }
        let funding = state.collateral.get(&state::id_key(&id));
        let claim = state
            .aethel
            .guarantee_claims
            .values()
            .find(|claim| claim.guarantee_id == id);
        let clearing = state
            .deccp
            .as_ref()
            .and_then(|c| c.book.confidential_guarantee_hold(&id))
            .map(|hold| {
                serde_json::json!({"status":hold.status,"exposure":hold.bound_exposure_id,
                "receipt":hold.defmi_settlement_receipt})
            });
        // `funding` is the funded guarantee as consensus stores it: the cash
        // hold with its draw, the recovery destination fixed at funding, and
        // the recovery note once a claim has created it. A reader decodes it
        // with the same type the ledger writes.
        Ok(
            serde_json::json!({"funding":funding, "clearing":clearing, "escrow":funding.map(|f|f.escrow()),
            "claim":claim.map(|c|serde_json::json!({"id":c.claim_id,"paid":c.claim_amount_commitment,
                "settlement":c.evidence.settlement_digest}))}),
        )
    }

    fn execute(
        &self,
        ledger: &mut LedgerState,
        params: &Map<String, Value>,
        authorizer: &QuorumAuthorizer,
        timestamp: u64,
    ) -> Result<[u8; 32], String> {
        defmi_avalanche_vm::application::require_keys(
            params,
            &["application", "method", "params"],
        )?;
        if params.get("application").and_then(Value::as_str) != Some(APPLICATION_ID) {
            return Err("unknown application for this Aethel host".into());
        }
        let method = params
            .get("method")
            .and_then(Value::as_str)
            .ok_or_else(|| "application method must be a string".to_owned())?;
        let fields = params
            .get("params")
            .and_then(Value::as_object)
            .ok_or_else(|| "application params must be an object".to_owned())?;
        let mut state = state::State::from_ledger(ledger.clone())?;
        let statement = execution::execute(&mut state, method, fields, authorizer, timestamp)?;
        state.validate()?;
        *ledger = state.into_ledger()?;
        Ok(statement)
    }
}

pub fn vm() -> QommVm {
    QommVm::with_application(Arc::new(AethelRuntime))
}

#[cfg(test)]
mod preflight_tests {
    use super::*;

    #[test]
    fn preflight_rejects_invalid_command_synchronously_without_mutating_ledger() {
        let runtime = AethelRuntime;
        assert!(runtime.requires_accepted_state_admission());
        let ledger = LedgerState::default();
        let before_root = ledger.root();
        let signer = zkfmi_crypto::hybrid::signature::HybridSigner::generate().unwrap();
        let key = zkfmi_crypto::key::KeyRecord {
            participant_id: zkfmi_crypto::key::ParticipantId::new("node-1").unwrap(),
            key_id: zkfmi_crypto::key::KeyId::new("k1").unwrap(),
            suite: zkfmi_crypto::suite::Suite::new(zkfmi_crypto::suite::SuiteId::Ed25519MlDsa65),
            key_version: 1,
            purpose: zkfmi_crypto::key::KeyPurpose::Governance,
            public_key: zkfmi_crypto::traits::Signer::public_key(&signer),
            not_before: 1,
            not_after: 10_000,
            revoked_at: None,
            rotation_proof: None,
            dekyx_binding: None,
        };
        let mut members = std::collections::BTreeMap::new();
        members.insert("node-1".to_string(), key);
        let auth = QuorumAuthorizer::new(members, 1, 1, "aethel-preflight-test").unwrap();
        let mut bad_params = Map::new();
        bad_params.insert("application".into(), Value::String(APPLICATION_ID.into()));
        bad_params.insert(
            "method".into(),
            Value::String("defmivm.unknownMethod".into()),
        );
        bad_params.insert("params".into(), Value::Object(Map::new()));

        let err = runtime
            .preflight(&ledger, &bad_params, &auth, 100)
            .expect_err("invalid method must be rejected synchronously");
        assert!(!err.is_empty());
        assert_eq!(ledger.root(), before_root);
    }
}
