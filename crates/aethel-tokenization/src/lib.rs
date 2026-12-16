//! Receivable tokenization: what a token of an Aethel receivable is, how much
//! of it may exist, and what an external asset ledger is asked to do.
//!
//! A [`TokenSeries`] binds one Aethel receivable series to one DeFMI asset
//! and fixes the unit of the token (whole receivable or fractions), the
//! optional tranches, the issuance cap, the transfer restriction, and the
//! conditions under which units are redeemed. An [`IssuanceAuthorization`]
//! opens the unit count a host proved for one `ReceivableIssuance`; every
//! [`SupplyIntent`] (mint or burn) names that issuance and its series, and
//! supply accounting refuses a mint beyond the authorization or a burn beyond
//! what was minted.
//!
//! This crate holds no balances. Who owns how many units is DeFMI's ledger;
//! the crate emits validated intents through [`AssetLedgerPort`] and records
//! the receipts the ledger returns. Its [`TokenizationBook`] stores series,
//! authorizations, per-issuance supply counters, and intents, and nothing
//! keyed by a holder.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use aethel_core::{LossLayer, ReceivableIssuance, ReceivableSeries};
use aethel_types::{
    digest, id_key, signed_time_has_arrived, valid_time, valid_window, Commitment, EncodingError,
    Identifier, ZERO,
};

const TOKEN_SERIES_DOMAIN: &[u8] = b"AETHEL:TOKEN-SERIES:v1";
const ISSUANCE_AUTHORIZATION_DOMAIN: &[u8] = b"AETHEL:ISSUANCE-AUTHORIZATION:v1";
const SUPPLY_INTENT_DOMAIN: &[u8] = b"AETHEL:SUPPLY-INTENT:v1";
const TOKENIZATION_BOOK_DOMAIN: &[u8] = b"AETHEL:TOKENIZATION-BOOK:v1";

mod book;
#[cfg(test)]
mod tests;
mod types;

pub use book::{BurnRequest, MintRequest, TokenizationBook};
pub use types::*;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum TokenizationError {
    #[error("tokenization record encoding failed")]
    Encoding,
    #[error("tokenization state is invalid")]
    InvalidState,
    #[error("token series is invalid")]
    InvalidTokenSeries,
    #[error("token series is unknown")]
    UnknownTokenSeries,
    #[error("token series already exists for this receivable series")]
    DuplicateTokenSeries,
    #[error("token series is frozen, redeemed, or past maturity")]
    TokenSeriesUnavailable,
    #[error("token series does not describe the Aethel receivable series")]
    SeriesMismatch,
    #[error("issuance authorization is invalid")]
    InvalidAuthorization,
    #[error("issuance authorization does not describe the Aethel issuance")]
    IssuanceMismatch,
    #[error("issuance authorization is unknown")]
    UnknownAuthorization,
    #[error("issuance or note is already authorized")]
    DuplicateAuthorization,
    #[error("supply would exceed the bound receivable authorization")]
    SupplyExceedsAuthorization,
    #[error("burn would exceed the units minted")]
    BurnExceedsSupply,
    #[error("series redemption conditions do not permit this burn")]
    RedemptionNotPermitted,
    #[error("tranche is unknown for this series")]
    UnknownTranche,
    #[error("supply intent is invalid")]
    InvalidIntent,
    #[error("supply intent is unknown")]
    UnknownIntent,
    #[error("ledger rejected the supply intent")]
    IntentRejected,
    #[error("ledger outcome for the supply intent is unknown; reconcile before retrying")]
    IntentOutcomeUnknown,
    #[error("ledger receipt does not describe the intent")]
    InvalidReceipt,
    #[error("artifact is outside its validity window")]
    OutsideValidityWindow,
    #[error("operation or intent was already used")]
    Replay,
    #[error("arithmetic overflow")]
    ArithmeticOverflow,
}

impl From<EncodingError> for TokenizationError {
    fn from(_: EncodingError) -> Self {
        Self::Encoding
    }
}
