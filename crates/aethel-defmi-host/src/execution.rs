use crate::state::State;
use defmi::facility::QuorumAuthorizer;
pub(crate) use defmi_avalanche_vm::application::{authorize, require_keys};
use serde_json::{Map, Value};

mod aethel;
mod collateral;
mod deccp;
mod pqc;

pub(crate) use aethel::current_provider;

pub(crate) fn execute(
    state: &mut State,
    method: &str,
    params: &Map<String, Value>,
    authorizer: &QuorumAuthorizer,
    timestamp: u64,
) -> Result<[u8; 32], String> {
    match method {
        "defmivm.issueAethelProvider" => {
            aethel::register_provider(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelStream" => {
            aethel::register_stream(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelServicing" => {
            require_keys(params, &["request", "approval", "expectedBeforeRoot"])?;
            let request: crate::onchain_servicing::ServicingCommand =
                aethel::domain_field(params, "request")?;
            let statement = request.statement()?;
            authorize(state, params, statement, authorizer)?;
            aethel::ensure_global_operation_unused(state, request.operation_id)?;
            crate::onchain_servicing::apply(state, request.action, timestamp)?;
            aethel::record_global_operation(state, request.operation_id, statement);
            Ok(statement)
        }
        "defmivm.issueAethelStreamTransition" => {
            aethel::transition_stream(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelSeries" => {
            aethel::register_series(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelCredentialIssuer" => {
            aethel::register_credential_issuer(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelCredentialStatus" => {
            aethel::publish_credential_status(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelCreditDecision" => {
            aethel::record_credit_decision(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelGuarantee" => {
            aethel::record_guarantee(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelFundingQuote" => {
            aethel::record_funding_quote(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelReceivable" => {
            aethel::issue_receivable(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelDefault" => {
            aethel::record_default(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelGuaranteeFunding" => {
            collateral::fund(state, params, authorizer, timestamp)
        }
        "defmivm.registerAethelPqcAccount" => {
            collateral::register_pqc_account(state, params, authorizer)
        }
        "defmivm.registerAethelPqcGuaranteeCoverage" => {
            collateral::register_pqc_guarantee_coverage(state, params, authorizer)
        }
        "defmivm.issueAethelPqcGuaranteeFunding" => pqc::fund_pqc(state, params, authorizer),
        "defmivm.issueAethelPqcServicing" => {
            pqc::servicing_pqc(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelPqcGuaranteeClaim" => pqc::claim_pqc(state, params, authorizer),
        "defmivm.issueAethelPqcGuaranteeRefund" => pqc::refund_pqc(state, params, authorizer),
        "defmivm.issueAethelGuaranteeRefund" => {
            collateral::refund(state, params, authorizer, timestamp)
        }
        "defmivm.issueDeccpCashLock" => collateral::lock_cash(state, params, authorizer, timestamp),
        "defmivm.issueAethelGuaranteeClaim" => {
            aethel::claim_guarantee(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelGuaranteeRelease" => {
            aethel::release_guarantee(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelProviderKeyRotation" => {
            aethel::rotate_provider_key(state, params, authorizer, timestamp)
        }
        "defmivm.issueAethelProviderStatus" => {
            aethel::set_provider_status(state, params, authorizer, timestamp)
        }
        "defmivm.issueDeccpClearingBook" => {
            deccp::open_clearing_book(state, params, authorizer, timestamp)
        }
        "defmivm.issueDeccpMember" => deccp::admit_member(state, params, authorizer, timestamp),
        "defmivm.issueDeccpGuaranteeFacility" => {
            deccp::register_guarantee_facility(state, params, authorizer, timestamp)
        }
        _ => Err("unknown Aethel application method".into()),
    }
}

#[cfg(test)]
mod aethel_tests;
#[cfg(test)]
mod deccp_tests;

#[cfg(test)]
mod servicing_claim_tests;
