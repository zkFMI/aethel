//! Positive DeFMI settlement receipt application for one private obligation wallet.
//!
//! This adapter only credits an already queued payment after the same
//! `SettlementOrder` is found in an accepted DeFMI transaction receipt. It
//! never submits a transaction, changes Aethel stream state, or treats the
//! absence of a receipt as evidence of non-payment.

use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use defmi::{
    avalanche::AvalancheRpcClient,
    cross_domain::handle_commitment,
    facility::{SettlementOrder, StateLeg},
};
use merlin::Transcript;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zkfmi_zk::{
    pedersen::Pedersen,
    sigma::{prove_zero_opening, verify_zero_opening, OpeningProof},
};

use aethel_obligation_wallet::{
    ObligationWallet, PaymentRequest, Reconciliation, SettlementReceipt, SignedPayment,
    VerifiedReconcileError,
};
use aethel_types::Identifier;

use defmi_avalanche_vm::id::Id;

const PAYMENT_DELTA_CONTEXT: &[u8] = b"AETHEL:DEFMI:STREAM-PAYMENT-DELTA:v1";

/// Chain identity pinned by the wallet owner. This small type keeps receipt
/// verification independent from any local transaction outbox implementation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkIdentity {
    #[serde(rename = "networkID")]
    pub network_id: u32,
    #[serde(rename = "subnetID")]
    pub subnet_id: String,
    #[serde(rename = "chainID")]
    pub chain_id: String,
}

impl NetworkIdentity {
    pub fn read(client: &AvalancheRpcClient) -> Result<Self, String> {
        let identity: Self = serde_json::from_value(client.call("defmivm.network", json!({}))?)
            .map_err(|error| error.to_string())?;
        if identity.subnet_id.parse::<Id>()?.to_string() != identity.subnet_id
            || identity.chain_id.parse::<Id>()?.to_string() != identity.chain_id
        {
            return Err("DeFMI network identity contains noncanonical CB58 IDs".into());
        }
        Ok(identity)
    }
}

/// Wire form of a Schnorr proof that a commitment difference is only a
/// Pedersen blinding after subtracting the wallet's private expected amount.
/// No amount or account opening is included.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AmountDeltaOpeningProof {
    pub t: [u8; 32],
    pub z_value: [u8; 32],
    pub z_blinding: [u8; 32],
}

/// Owner-side evidence for one accepted account settlement. `tx_id` identifies
/// the signed DeFMI transaction; the order is re-hashed and compared with the
/// accepted transaction receipt before its account legs are trusted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NativePaymentEvidence {
    pub tx_id: String,
    pub order: SettlementOrder,
    pub payer_handle: Identifier,
    pub payee_handle: Identifier,
    pub payer_delta_proof: AmountDeltaOpeningProof,
    pub payee_delta_proof: AmountDeltaOpeningProof,
}

/// Verify a finalized DeFMI settlement and apply its receipt to the wallet's
/// existing reconciliation queue. The caller must use the trusted endpoint
/// and exact network/subnet/chain configured for this wallet.
///
/// The signed payment and its plaintext units remain in the local wallet. The
/// DeFMI transaction contains only the payment statement digest; this method
/// checks that each account commitment delta opens to the queued amount
/// without revealing either amount or account opening.
pub fn reconcile_native_payment(
    client: &AvalancheRpcClient,
    expected_network: &NetworkIdentity,
    wallet: &mut ObligationWallet,
    payment_id: &Identifier,
    evidence: &NativePaymentEvidence,
) -> Result<Reconciliation, VerifiedReconcileError> {
    wallet.reconcile_verified_with(payment_id, |signed_payment| {
        verify_native_receipt(
            client,
            expected_network,
            payment_id,
            signed_payment,
            evidence,
        )
    })
}

fn verify_native_receipt(
    client: &AvalancheRpcClient,
    expected_network: &NetworkIdentity,
    payment_id: &Identifier,
    signed_payment: &SignedPayment,
    evidence: &NativePaymentEvidence,
) -> Result<SettlementReceipt, String> {
    if NetworkIdentity::read(client)? != *expected_network {
        return Err(
            "DeFMI endpoint network, subnet, or chain differs from wallet configuration".into(),
        );
    }
    if signed_payment.payment.payment_id != *payment_id
        || evidence.order.payment_instruction_digest
            != signed_payment
                .payment
                .statement()
                .map_err(|e| e.to_string())?
    {
        return Err("accepted DeFMI order does not bind the queued signed payment".into());
    }

    let payment = &signed_payment.payment;
    if payment.obligor_commitment != handle_commitment(&evidence.payer_handle)
        || payment.payee_commitment != handle_commitment(&evidence.payee_handle)
        || evidence.payer_handle == evidence.payee_handle
    {
        return Err("wallet payment is not opted in to these DeFMI account handles".into());
    }

    let order_statement = evidence.order.statement()?;
    if evidence.order.legs.len() != 2 {
        return Err("native stream payment must have exactly payer and payee account legs".into());
    }
    let payer_leg = evidence
        .order
        .legs
        .iter()
        .find(|leg| leg.handle == evidence.payer_handle)
        .ok_or_else(|| "accepted order has no opted-in payer account leg".to_owned())?;
    let payee_leg = evidence
        .order
        .legs
        .iter()
        .find(|leg| leg.handle == evidence.payee_handle)
        .ok_or_else(|| "accepted order has no opted-in payee account leg".to_owned())?;
    if payer_leg.handle == payee_leg.handle
        || payer_leg.asset_id != payment.settlement_asset_id
        || payee_leg.asset_id != payment.settlement_asset_id
    {
        return Err("accepted order account legs do not match the wallet asset and handles".into());
    }

    verify_delta_opening(
        payer_leg,
        false,
        payment.units,
        &evidence.payer_delta_proof,
        payment.payment_id,
        order_statement,
    )?;
    verify_delta_opening(
        payee_leg,
        true,
        payment.units,
        &evidence.payee_delta_proof,
        payment.payment_id,
        order_statement,
    )?;

    let accepted = client.call(
        "defmivm.txStatus",
        json!({"txID": evidence.tx_id, "includeBlockDetails": true}),
    )?;
    if accepted.get("status").and_then(Value::as_str) != Some("accepted")
        || accepted.get("method").and_then(Value::as_str) != Some("defmivm.issueSettlement")
    {
        return Err("DeFMI has not accepted this native settlement operation".into());
    }
    let tx_id = accepted
        .get("txID")
        .and_then(Value::as_str)
        .ok_or_else(|| "accepted DeFMI receipt has no transaction ID".to_owned())?;
    if tx_id != evidence.tx_id {
        return Err("DeFMI accepted receipt names another transaction".into());
    }
    let accepted_statement = decode_id(&accepted, "statement")?;
    if accepted_statement != order_statement {
        return Err("accepted DeFMI operation statement differs from the supplied order".into());
    }
    let finalized_at = accepted
        .get("acceptedAt")
        .and_then(Value::as_u64)
        .filter(|at| *at > 0)
        .ok_or_else(|| "accepted DeFMI receipt has no canonical block timestamp".to_owned())?;
    if accepted.get("height").and_then(Value::as_u64).unwrap_or(0) == 0
        || accepted.get("blockID").and_then(Value::as_str).is_none()
    {
        return Err("accepted DeFMI receipt is missing canonical block identity".into());
    }

    Ok(SettlementReceipt {
        payment_id: *payment_id,
        receipt_digest: order_statement,
        settled_units: payment.units,
        finalized_at,
    })
}

fn decode_id(value: &Value, field: &str) -> Result<[u8; 32], String> {
    hex::decode(
        value
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("accepted DeFMI receipt has no {field}"))?,
    )
    .map_err(|error| error.to_string())?
    .try_into()
    .map_err(|_| format!("accepted DeFMI receipt {field} must contain 32 bytes"))
}

fn verify_delta_opening(
    leg: &StateLeg,
    is_credit: bool,
    expected_units: u64,
    wire: &AmountDeltaOpeningProof,
    payment_id: Identifier,
    order_statement: [u8; 32],
) -> Result<(), String> {
    let key = Pedersen::new(b"qomm:defmi:v1");
    let residual = delta_residual(&key, leg, is_credit, expected_units)?;
    let t = decompress(wire.t, "opening proof nonce")?;
    let z_value = Option::<Scalar>::from(Scalar::from_canonical_bytes(wire.z_value))
        .ok_or_else(|| "opening proof value response is not canonical".to_owned())?;
    let z_blinding = Option::<Scalar>::from(Scalar::from_canonical_bytes(wire.z_blinding))
        .ok_or_else(|| "opening proof blinding response is not canonical".to_owned())?;
    let proof = OpeningProof {
        t,
        z_value,
        z_blinding,
    };
    let mut transcript = payment_delta_transcript(payment_id, order_statement, leg, is_credit);
    if !verify_zero_opening(&key, &mut transcript, &residual, &proof) {
        return Err(
            "account commitment delta does not open to the private wallet payment amount".into(),
        );
    }
    Ok(())
}

fn decompress(bytes: [u8; 32], field: &str) -> Result<RistrettoPoint, String> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or_else(|| format!("{field} is not a canonical Ristretto point"))
}

fn delta_residual(
    key: &Pedersen,
    leg: &StateLeg,
    is_credit: bool,
    expected_units: u64,
) -> Result<RistrettoPoint, String> {
    let before = decompress(leg.before_commitment, "before account commitment")?;
    let after = decompress(leg.after_commitment, "after account commitment")?;
    let delta = if is_credit {
        after - before
    } else {
        before - after
    };
    let public_amount = key.commit(&Scalar::from(expected_units), &Scalar::ZERO);
    Ok(delta - public_amount)
}

fn payment_delta_transcript(
    payment_id: Identifier,
    order_statement: [u8; 32],
    leg: &StateLeg,
    is_credit: bool,
) -> Transcript {
    let mut transcript = Transcript::new(PAYMENT_DELTA_CONTEXT);
    transcript.append_message(b"payment", &payment_id);
    transcript.append_message(b"order", &order_statement);
    transcript.append_message(b"handle", &leg.handle);
    transcript.append_message(b"asset", &leg.asset_id);
    transcript.append_message(b"sequence", &leg.before_sequence.to_be_bytes());
    transcript.append_message(b"direction", if is_credit { b"credit" } else { b"debit" });
    transcript
}

/// Produce one account owner's proof locally. For a credit supply the after-minus-before
/// blinding difference. For a debit supply the before-minus-after difference.
pub fn prove_native_payment_delta(
    order: &SettlementOrder,
    payment: &PaymentRequest,
    handle: Identifier,
    blinding_delta: Scalar,
) -> Result<AmountDeltaOpeningProof, String> {
    let statement = order.statement()?;
    if order.payment_instruction_digest != payment.statement().map_err(|e| e.to_string())?
        || order.legs.len() != 2
    {
        return Err("order differs from the signed two-leg payment instruction".into());
    }
    let identity = handle_commitment(&handle);
    let is_credit = match (
        identity == payment.payee_commitment,
        identity == payment.obligor_commitment,
    ) {
        (true, false) => true,
        (false, true) => false,
        _ => {
            return Err("payment does not designate this account as a unique payer or payee".into())
        }
    };
    let leg = order
        .legs
        .iter()
        .find(|l| l.handle == handle && l.asset_id == payment.settlement_asset_id)
        .ok_or("payment leg or asset is absent from the order")?;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let residual = delta_residual(&key, leg, is_credit, payment.units)?;
    if key.commit(&Scalar::ZERO, &blinding_delta) != residual {
        return Err("account opening does not match the payment delta".into());
    }
    let mut transcript = payment_delta_transcript(payment.payment_id, statement, leg, is_credit);
    let proof = prove_zero_opening(
        &key,
        &mut transcript,
        &residual,
        &blinding_delta,
        &mut rand_core::OsRng,
    );
    Ok(AmountDeltaOpeningProof {
        t: proof.t.compress().to_bytes(),
        z_value: proof.z_value.to_bytes(),
        z_blinding: proof.z_blinding.to_bytes(),
    })
}
