//! A payment between two cash accounts, settled on the ledger, and the
//! command that records it on a repayment book.
//!
//! The settlement order's digests of the payment instruction, the proof and
//! the market statement are placeholders. The ledger requires them to be
//! nonzero and binds them into the statement the approvers sign; it verifies
//! neither what they name nor that the legs balance. What a payment must
//! prove before it is approved is outside these scenarios, which are about
//! how the ledger and a repayment book treat an order once settled.

use super::claim_settlement::require_account;
use super::network::Network;
use super::provider::StreamRegistered;
use super::{id, now, settled_root, submit, Balance, Opened};
use aethel_defmi_host::onchain_servicing::{
    prove_amount, AmountPurpose, ServicingAction, ServicingCommand,
};
use defmi::facility::{SettlementOrder, StateLeg};
use serde_json::{json, Value};

/// A cash account with the balance the scenario expects the chain to hold.
#[derive(Clone, Copy)]
pub(super) struct Held {
    pub handle: [u8; 32],
    pub balance: Balance,
}

/// A payment settled on the ledger, with both accounts as it left them.
pub(super) struct Settlement {
    pub order: SettlementOrder,
    pub receipt: Value,
    pub payer: Held,
    pub payee: Held,
    /// Each account as every validator answers it once the order is settled.
    pub accounts: Value,
}

/// Move `amount` from `payer` to `payee` with a plain account settlement and
/// require the two new balances on every validator.
pub(super) fn settle_payment(
    net: &Network,
    asset_id: [u8; 32],
    payer: Held,
    payee: Held,
    amount: Opened,
) -> Settlement {
    let after = [
        Held {
            balance: payer.balance.debited(amount),
            ..payer
        },
        Held {
            balance: payee.balance.credited(amount),
            ..payee
        },
    ];
    let leg = |before: &Held, after: &Held| StateLeg {
        handle: before.handle,
        asset_id,
        before_commitment: before.balance.funds.commitment(),
        after_commitment: after.balance.funds.commitment(),
        before_sequence: before.balance.sequence,
    };
    let order = SettlementOrder {
        operation_id: id(0xc2),
        nullifier: id(0xc3),
        deadline: now() + 3_600,
        payment_instruction_digest: id(0xc4),
        proof_digest: id(0xc5),
        market_statement_digest: id(0xc6),
        legs: vec![leg(&payer, &after[0]), leg(&payee, &after[1])],
    };
    let legs = order
        .legs
        .iter()
        .map(|leg| {
            json!({
                "handle":hex::encode(leg.handle),"assetID":hex::encode(leg.asset_id),
                "beforeCommitment":hex::encode(leg.before_commitment),
                "afterCommitment":hex::encode(leg.after_commitment),
                "beforeSequence":leg.before_sequence,
            })
        })
        .collect::<Vec<_>>();
    let receipt = submit(
        &net.peers[0],
        &net.authorizer,
        &net.keys,
        "defmivm.issueSettlement",
        json!({"order":{
            "operationID":hex::encode(order.operation_id),"nullifier":hex::encode(order.nullifier),
            "deadline":order.deadline,
            "paymentInstructionDigest":hex::encode(order.payment_instruction_digest),
            "proofDigest":hex::encode(order.proof_digest),
            "marketStatementDigest":hex::encode(order.market_statement_digest),
            "legs":legs,
        }}),
        order.statement().unwrap(),
        false,
    );
    let root = settled_root(&net.peers, "after the borrower's payment");
    assert_eq!(root, receipt["afterRoot"]);
    let [payer, payee] = after;
    let accounts = json!({
        "payer":require_account(&net.peers, &root, "the borrower's account after its payment", payer.handle, payer.balance),
        "payee":require_account(&net.peers, &root, "the collection account after the payment", payee.handle, payee.balance),
    });
    Settlement {
        order,
        receipt,
        payer,
        payee,
        accounts,
    }
}

/// The command that records `settlement` on the installment's repayment book
/// as a credit of `amount` to its collection account.
pub(super) fn credit_movement(
    streamed: &StreamRegistered,
    settlement: &Settlement,
    amount: Opened,
    operation: u8,
) -> ServicingCommand {
    let order = settlement.order.statement().unwrap();
    ServicingCommand {
        operation_id: id(operation),
        action: ServicingAction::Movement {
            stream: streamed.stream_id,
            installment: 1,
            order: settlement.order.clone(),
            credit: true,
            proof: prove_amount(
                AmountPurpose::Movement {
                    terms: streamed.service_terms.digest().unwrap(),
                    installment: 1,
                    order,
                    credit: true,
                },
                amount.value,
                amount.blinding,
            )
            .unwrap(),
        },
    }
}
