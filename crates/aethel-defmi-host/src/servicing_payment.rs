//! Apply a verified payment to the private wallet and the servicing schedule.

use aethel_obligation_wallet::{ObligationWallet, Reconciliation};
use aethel_provider_sdk::ProviderRegistry;
use aethel_servicing::{PaymentEvidence, ServicingBook};
use aethel_types::{id_key, Identifier};
use defmi::avalanche::AvalancheRpcClient;

use crate::incoming_payment::{reconcile_native_payment, NativePaymentEvidence, NetworkIdentity};

/// A signed servicing observation and the native transfer that funds it.
pub struct NativeServicingPayment<'a> {
    pub payment_id: Identifier,
    pub native: &'a NativePaymentEvidence,
    pub observation: PaymentEvidence,
}

/// Verify the accepted transaction, both confidential account deltas and the
/// provider's allocation to the installment authorized by the payer. Commit the
/// two private books together in memory. Persist their normal owner snapshots
/// after success. Exact retries repair a partially persisted pair of snapshots.
pub fn apply_native_servicing_payment<R: ProviderRegistry>(
    client: &AvalancheRpcClient,
    network: &NetworkIdentity,
    wallet: &mut ObligationWallet,
    servicing: &mut ServicingBook,
    registry: &R,
    payment: NativeServicingPayment<'_>,
    now: u64,
) -> Result<Reconciliation, String> {
    let queued = &wallet
        .entry(&payment.payment_id)
        .map_err(|e| e.to_string())?
        .payment
        .payment;
    let observation = payment.observation;
    let due = servicing
        .terms
        .installment(queued.installment_sequence)
        .ok_or("servicing schedule has no matching installment")?;
    if servicing.terms.stream_id != queued.stream_id
        || queued.due_at != due.due_at
        || observation.stream_id != queued.stream_id
        || observation.installment_sequence != queued.installment_sequence
        || observation.paid_units != queued.units
    {
        return Err("servicing observation differs from the signed payment or its schedule".into());
    }
    let mut next_wallet = wallet.clone();
    let result = reconcile_native_payment(
        client,
        network,
        &mut next_wallet,
        &payment.payment_id,
        payment.native,
    )
    .map_err(|e| e.to_string())?;
    if !matches!(
        result,
        Reconciliation::Matched | Reconciliation::AlreadyReconciled
    ) {
        return Err("native payment was not matched to the wallet queue".into());
    }
    let receipt = next_wallet
        .receipts
        .get(&id_key(&payment.payment_id))
        .ok_or("verified wallet receipt is missing")?;
    if observation.source_evidence_digest != receipt.receipt_digest
        || observation.observed_at != receipt.finalized_at
        || observation.paid_units != receipt.settled_units
    {
        return Err("servicing observation differs from the finalized native payment".into());
    }
    servicing
        .record_fully_allocated_payment(observation, registry, now)
        .map_err(|e| e.to_string())?;
    *wallet = next_wallet;
    Ok(result)
}
