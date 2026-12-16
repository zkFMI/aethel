//! Pure post-quantum (`PqcMode::On`) Aethel RPC execution handlers for guarantee
//! funding, on-chain servicing, shortfall assessment, claim settlement, and refund.

use super::{
    aethel::{domain_field, ensure_global_operation_unused, record_global_operation},
    authorize, require_keys,
};
use crate::onchain_servicing::pqc::{
    apply_pqc_claim, apply_pqc_funding, apply_pqc_refund, apply_pqc_servicing, PqcServicingAction,
};
use crate::state::State;
use defmi::facility::QuorumAuthorizer;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

fn to_64(bytes: Vec<u8>, label: &str) -> Result<[u8; 64], String> {
    bytes
        .try_into()
        .map_err(|_| format!("{label} must be 64 bytes"))
}

pub(super) fn fund_pqc(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "operationId",
            "guaranteeId",
            "streamId",
            "sourceHandle",
            "beneficiaryHandle",
            "ownerPqSignature",
            "remainingBalanceCommitment",
            "remainingRangeProof",
            "coverageRangeProof",
            "differenceProof",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let guarantee_id: [u8; 32] = domain_field(params, "guaranteeId")?;
    let stream_id: [u8; 32] = domain_field(params, "streamId")?;
    let source_handle: [u8; 32] = domain_field(params, "sourceHandle")?;
    let beneficiary_handle: [u8; 32] = domain_field(params, "beneficiaryHandle")?;
    let owner_sig: Vec<u8> = domain_field(params, "ownerPqSignature")?;
    let rem_comm = to_64(
        domain_field(params, "remainingBalanceCommitment")?,
        "remainingBalanceCommitment",
    )?;
    let rem_proof: Vec<u8> = domain_field(params, "remainingRangeProof")?;
    let cov_proof: Vec<u8> = domain_field(params, "coverageRangeProof")?;
    let diff_proof: Vec<u8> = domain_field(params, "differenceProof")?;

    let statement: [u8; 32] = Sha256::new()
        .chain_update(b"AETHEL:PQC-FUND-GUARANTEE:v1")
        .chain_update(operation_id)
        .chain_update(guarantee_id)
        .chain_update(stream_id)
        .chain_update(source_handle)
        .chain_update(beneficiary_handle)
        .chain_update(rem_comm)
        .finalize()
        .into();
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    let policy = state.deployment_crypto_policy.clone();
    apply_pqc_funding(
        policy.as_ref(),
        &mut state.pqc,
        guarantee_id,
        stream_id,
        source_handle,
        beneficiary_handle,
        statement,
        &owner_sig,
        rem_comm,
        &rem_proof,
        &cov_proof,
        &diff_proof,
    )?;
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}

pub(super) fn servicing_pqc(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
    now: u64,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &["operationId", "action", "approval", "expectedBeforeRoot"],
    )?;
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let action: PqcServicingAction = domain_field(params, "action")?;
    let action_bytes = serde_json::to_vec(&action).map_err(|e| e.to_string())?;
    let statement: [u8; 32] = Sha256::new()
        .chain_update(b"AETHEL:PQC-SERVICING-ACTION:v1")
        .chain_update(operation_id)
        .chain_update(&action_bytes)
        .finalize()
        .into();
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    let policy = state.deployment_crypto_policy.clone();
    apply_pqc_servicing(policy.as_ref(), &mut state.pqc, action, now)?;
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}

pub(super) fn claim_pqc(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "operationId",
            "guaranteeId",
            "streamId",
            "installment",
            "payeeHandle",
            "claimAmountCommitment",
            "unusedCoverageCommitment",
            "coverageDifferenceProof",
            "debtRemainderCommitment",
            "debtCapProof",
            "newPayeeBalanceCommitment",
            "payeeCreditProof",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let guarantee_id: [u8; 32] = domain_field(params, "guaranteeId")?;
    let stream_id: [u8; 32] = domain_field(params, "streamId")?;
    let installment: u64 = domain_field(params, "installment")?;
    let payee_handle: [u8; 32] = domain_field(params, "payeeHandle")?;
    let claim_comm = to_64(
        domain_field(params, "claimAmountCommitment")?,
        "claimAmountCommitment",
    )?;
    let unused_comm = to_64(
        domain_field(params, "unusedCoverageCommitment")?,
        "unusedCoverageCommitment",
    )?;
    let cov_diff: Vec<u8> = domain_field(params, "coverageDifferenceProof")?;
    let debt_rem = to_64(
        domain_field(params, "debtRemainderCommitment")?,
        "debtRemainderCommitment",
    )?;
    let debt_cap: Vec<u8> = domain_field(params, "debtCapProof")?;
    let payee_bal = to_64(
        domain_field(params, "newPayeeBalanceCommitment")?,
        "newPayeeBalanceCommitment",
    )?;
    let payee_proof: Vec<u8> = domain_field(params, "payeeCreditProof")?;

    let statement: [u8; 32] = Sha256::new()
        .chain_update(b"AETHEL:PQC-CLAIM-GUARANTEE:v1")
        .chain_update(operation_id)
        .chain_update(guarantee_id)
        .chain_update(stream_id)
        .chain_update(installment.to_be_bytes())
        .chain_update(payee_handle)
        .chain_update(claim_comm)
        .chain_update(unused_comm)
        .chain_update(debt_rem)
        .chain_update(payee_bal)
        .finalize()
        .into();
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    let policy = state.deployment_crypto_policy.clone();
    apply_pqc_claim(
        policy.as_ref(),
        &mut state.pqc,
        operation_id,
        guarantee_id,
        stream_id,
        installment,
        payee_handle,
        claim_comm,
        unused_comm,
        &cov_diff,
        debt_rem,
        &debt_cap,
        payee_bal,
        &payee_proof,
    )?;
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}

pub(super) fn refund_pqc(
    state: &mut State,
    params: &Map<String, Value>,
    authority: &QuorumAuthorizer,
) -> Result<[u8; 32], String> {
    require_keys(
        params,
        &[
            "operationId",
            "guaranteeId",
            "newSourceBalanceCommitment",
            "balanceProof",
            "approval",
            "expectedBeforeRoot",
        ],
    )?;
    let operation_id: [u8; 32] = domain_field(params, "operationId")?;
    let guarantee_id: [u8; 32] = domain_field(params, "guaranteeId")?;
    let new_bal = to_64(
        domain_field(params, "newSourceBalanceCommitment")?,
        "newSourceBalanceCommitment",
    )?;
    let bal_proof: Vec<u8> = domain_field(params, "balanceProof")?;

    let statement: [u8; 32] = Sha256::new()
        .chain_update(b"AETHEL:PQC-REFUND-GUARANTEE:v1")
        .chain_update(operation_id)
        .chain_update(guarantee_id)
        .chain_update(new_bal)
        .finalize()
        .into();
    authorize(state, params, statement, authority)?;
    ensure_global_operation_unused(state, operation_id)?;
    let policy = state.deployment_crypto_policy.clone();
    apply_pqc_refund(
        policy.as_ref(),
        &mut state.pqc,
        guarantee_id,
        new_bal,
        &bal_proof,
    )?;
    record_global_operation(state, operation_id, statement);
    Ok(statement)
}
