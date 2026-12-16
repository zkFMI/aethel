//! The obligor's side of an Aethel stream.
//!
//! An obligation wallet knows the payment schedule it owes, the bounded
//! pre-authorizations under which payments may be signed, and the state of
//! every payment it has sent: pending, in flight, retrying, acknowledged, or
//! abandoned. It produces [`SigningRequest`]s for the obligor's signer, keeps a
//! durable outbound queue with at-least-once delivery and idempotent
//! acknowledgement, and reconciles against receipts from the authoritative
//! Aethel/DeFMI side.
//!
//! The wallet is not a ledger. The only paid amount it reports is the sum of
//! receipts it has reconciled; a queued or in-flight payment counts for
//! nothing until the authoritative side says it settled.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_types::{
    digest, id_key, is_verifying_key, valid_time, valid_window, verify_key_signature, Commitment,
    EncodingError, Identifier, MAX_UNIX_TIME, ZERO,
};

#[cfg(feature = "hybrid")]
use zkfmi_crypto::{
    hybrid::signature::HybridVerifier,
    key::{KeyPurpose, KeyRecord},
    suite::{Suite, SuiteId},
    traits::Verifier,
};

const PAYMENT_DOMAIN: &[u8] = b"AETHEL:OBLIGOR-PAYMENT:v1";
const WALLET_DOMAIN: &[u8] = b"AETHEL:OBLIGATION-WALLET:v1";
/// The hybrid payment suite; both components are always required.
#[cfg(feature = "hybrid")]
pub const PAYMENT_SUITE: Suite = Suite::new(SuiteId::Ed25519MlDsa65);

#[cfg(test)]
mod tests;
mod types;
mod wallet;

pub use types::*;
pub use wallet::ObligationWallet;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum WalletError {
    #[error("wallet record encoding failed")]
    Encoding,
    #[error("wallet state is invalid")]
    InvalidState,
    #[error("payment schedule is invalid")]
    InvalidSchedule,
    #[error("installment is not in the schedule")]
    UnknownInstallment,
    #[error("an unsettled payment for this installment is already queued")]
    InstallmentAlreadyQueued,
    #[error("pre-authorization is invalid")]
    InvalidAuthorization,
    #[error("pre-authorization does not describe this schedule")]
    AuthorizationMismatch,
    #[error("pre-authorization is unknown")]
    UnknownAuthorization,
    #[error("payment exceeds the pre-authorization ceiling")]
    ExceedsAuthorization,
    #[error("payment is outside the pre-authorization window")]
    OutsideValidityWindow,
    #[error("payment request is invalid")]
    InvalidPayment,
    #[error("payment does not describe its scheduled installment")]
    ScheduleMismatch,
    #[error("payment signature is invalid")]
    InvalidSignature,
    #[error("payment is unknown to the queue")]
    UnknownPayment,
    #[error("queue entry is not in a state that allows this transition")]
    NotReady,
    #[error("settlement receipt is invalid")]
    InvalidReceipt,
    #[error("retry policy is invalid")]
    InvalidRetryPolicy,
    #[error("payment, authorization, or receipt was already recorded differently")]
    Replay,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

impl From<EncodingError> for WalletError {
    fn from(_: EncodingError) -> Self {
        Self::Encoding
    }
}
