//! Aethel: programmable payment-stream receivables.
//!
//! The payment stream itself becomes the receivable, and independent credit,
//! guarantee, funding, and servicing providers plug into it. This crate is the
//! single entry point over the module crates, each of which is usable on its
//! own:
//!
//! | module | crate | owns |
//! |---|---|---|
//! | [`types`] | `aethel-types` | identifiers, commitments, canonical digests |
//! | [`provider`] | `aethel-provider-sdk` | the provider plug-in contract and every provider-signed artifact |
//! | [`protocol`] | `aethel-core` | the authoritative Aethel book: streams, series, issuance, default, claim |
//! | [`tokenization`] | `aethel-tokenization` | token series, supply caps, and supply intents for the asset ledger |
//! | [`distribution`] | `aethel-distribution` | venue-neutral circulation requests, fills, and settlement contexts |
//! | [`obligation_wallet`] | `aethel-obligation-wallet` | the obligor's schedule, pre-authorization, queue, and reconciliation |
//! | [`servicing`] | `aethel-servicing` | payment evidence, delinquency, cure, and evidence-backed default |
//!
//! What Aethel does not own stays outside, behind two ports: a settlement
//! rail (the system that backs guarantees and funding and settles issuances,
//! releases and claims) and a qualification port (who stands behind an
//! anonymous line). zkFMI (zkPI, DeFMI, DeCCP, DeKYX) is one implementation
//! of those ports, in `aethel-defmi-host` and `aethel-dekyx`;
//! `aethel-rail-attested` is another, backed by operator-signed attestations.
//! None of the module crates depends on zkFMI.

#![forbid(unsafe_code)]

pub use aethel_core as protocol;
pub use aethel_distribution as distribution;
pub use aethel_obligation_wallet as obligation_wallet;
pub use aethel_provider_sdk as provider;
pub use aethel_servicing as servicing;
pub use aethel_tokenization as tokenization;
pub use aethel_types as types;

/// The names a host adapter needs most often.
pub mod prelude {
    pub use aethel_core::{
        allocate_loss_waterfall, allocate_subrogation_recovery, verify_claim_respects_seniority,
        AethelBook, AethelError, ClaimDrawAllocation, ConfidentialArtifact, GuaranteeClaim,
        GuaranteeTrancheState, LossAllocationPlan, QualificationPort, ReceivableIssuance,
        ReceivableSeries, ReceivableStatus, RegisterSeries, RegisteredStream, SeriesPolicy,
        SettlementRail, SubrogationPayout, SubrogationPriority, SubrogationWaterfallPlan,
    };
    pub use aethel_distribution::{
        CirculationRequest, DistributionBook, DistributionError, SettlementContext,
        SettlementOutcome, Side, Venue, VenueFill, VenueHandoff,
    };
    pub use aethel_obligation_wallet::{
        EnqueueOutcome, ObligationWallet, PaymentSchedule, PreAuthorization, Reconciliation,
        RetryPolicy, SettlementReceipt, SignedPayment, SigningRequest, WalletError,
    };
    pub use aethel_provider_sdk::{
        sign_artifact, CreditDecision, DefaultAttestation, FundingQuote, GuaranteeCommitment,
        GuaranteeRelease, ProviderCapability, ProviderDefinition, ProviderError, ProviderRegistry,
        ProviderStatus, RegisterProvider, RegisterStream, RotateProviderKey, SetProviderStatus,
        SignedArtifact, StreamState, StreamStatus, StreamTransition,
    };
    pub use aethel_servicing::{
        DefaultEvidence, PaymentEvidence, ServicingBook, ServicingError, ServicingStatus,
        ServicingTerms,
    };
    pub use aethel_tokenization::{
        AssetLedgerPort, BurnRequest, IssuanceAuthorization, LedgerApplyOutcome,
        LedgerIntentStatus, MintRequest, RegisterTokenSeries, SupplyIntent, SupplyReceipt,
        TokenSeries, TokenizationBook, TokenizationError, TransferRestriction,
    };
    pub use aethel_types::{
        Commitment, FundingBacking, GuaranteeAuthority, GuaranteeBacking, Identifier,
        Qualification, QualificationRequest, RailId, SettlementEvidence, SubjectBinding,
        SubjectKind, MAX_UNIX_TIME, ZERO,
    };
}
