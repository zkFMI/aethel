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
#[derive(Default)]
pub struct AethelRuntime;

impl ApplicationRuntime for AethelRuntime {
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
