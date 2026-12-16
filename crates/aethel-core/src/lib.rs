//! Aethel's protocol state above whatever rail settles it.
//!
//! Aethel does not copy a ledger's asset, note, DvP, reservation, or guarantee
//! facility books.  This crate records what those primitives *mean* for a
//! streaming receivable: which signed stream state is current, which providers
//! are allowed to attest, underwrite, guarantee, fund, or service it, and which
//! exact combination was bound into a one-use receivable issuance.
//!
//! Everything the book does not own it reaches through two ports (see
//! [`ports`]). A [`SettlementRail`] verifies that a guarantee or funding
//! backing is live and that a settlement witness settles exactly the
//! artifact the book is about to record; a [`QualificationPort`] verifies who
//! stands behind an anonymous line. The book changes nothing until the port
//! has answered. zkFMI (zkPI, DeFMI, DeCCP, DeKYX) is one implementation of
//! those ports; this crate depends on none of it.
//!
//! The provider contract (capabilities, artifact keys, and every
//! provider-signed artifact type) lives in `aethel-provider-sdk` so a provider
//! can integrate without this state machine; the shared identifier, digest and
//! rail-neutral record primitives live in `aethel-types`. Both are re-exported
//! here under their original names.

#![forbid(unsafe_code)]

mod book;
pub mod ports;
mod receivable;
mod subject;
pub mod waterfall;

pub use book::{AethelBook, AethelError, RegisteredStream};
pub use ports::{
    ClaimContext, FundingBackingContext, GuaranteeBackingContext, IssuanceContext,
    QualificationPort, ReleaseContext, SettlementRail,
};
pub use subject::{ConfidentialArtifact, ConfidentialSubjectBinding};
pub use waterfall::{
    allocate_loss_waterfall, allocate_subrogation_recovery, loss_layer_rank,
    verify_claim_respects_seniority, ClaimDrawAllocation, GuaranteeTrancheState,
    LossAllocationPlan, SubrogationPayout, SubrogationPriority, SubrogationWaterfallPlan,
};

/// The provider contract and the shared primitives, re-exported whole for
/// callers that want to name the crate boundary explicitly.
pub use aethel_provider_sdk;
pub use aethel_types;

pub use aethel_provider_sdk::{
    sign_artifact, CreditDecision, DefaultAttestation, FundingQuote, GuaranteeCommitment,
    GuaranteeRelease, GuaranteeStatus, LossLayer, ProviderCapability, ProviderDefinition,
    ProviderError, ProviderRegistry, ProviderStatus, RegisterProvider, RegisterStream,
    RetiredProviderKey, RotateProviderKey, SetProviderStatus, SignedArtifact, StreamState,
    StreamStatus, StreamTransition,
};
pub use aethel_types::{
    signed_time_has_arrived, Commitment, FundingBacking, GuaranteeAuthority, GuaranteeBacking,
    Identifier, Qualification, QualificationRequest, RailId, SettlementEvidence, SubjectBinding,
    SubjectKind, MAX_UNIX_TIME, ZERO,
};
pub use receivable::{
    GuaranteeClaim, ReceivableIssuance, ReceivableSeries, ReceivableStatus, RegisterSeries,
    SeriesPolicy,
};

pub(crate) use aethel_types::{id_key, valid_window};

use serde::Serialize;

pub(crate) fn digest<T: Serialize>(domain: &[u8], value: &T) -> Result<Commitment, AethelError> {
    aethel_types::digest(domain, value).map_err(|_| AethelError::Encoding)
}
