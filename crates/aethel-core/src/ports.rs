//! The two ports through which the book reaches anything it does not own.
//!
//! A [`SettlementRail`] is the system that holds value: it backs guarantees
//! and funding, and it settles issuances, releases and claims. The book asks
//! it to verify a backing before recording the artifact that names it, and to
//! verify a settlement witness before moving to the state that settlement
//! implies. zkFMI (zkPI, DeFMI and DeCCP) is one rail; a settlement system
//! that returns operator-signed confirmations is another.
//!
//! A [`QualificationPort`] decides who may stand behind an anonymous line. It
//! verifies a presentation against the exact request the book builds for one
//! artifact and returns the [`SubjectBinding`] the book stores.
//!
//! Both ports are pure at the book boundary: they read their own state and
//! answer; the book changes nothing until the answer is yes. Replay protection
//! for what the book stores (nullifiers, transcripts, references) is the
//! book's; replay protection inside the rail is the rail's.

use std::fmt::Display;

use aethel_types::{Commitment, QualificationRequest, RailId, SettlementEvidence, SubjectBinding};

use crate::{
    CreditDecision, FundingQuote, GuaranteeClaim, GuaranteeCommitment, GuaranteeRelease,
    ProviderDefinition, ReceivableIssuance, ReceivableSeries, StreamState,
};

/// What the book knows when a guarantee is offered: the guarantor, its
/// authority at the rail, the series and the stream state the guarantee binds.
#[derive(Clone, Copy, Debug)]
pub struct GuaranteeBackingContext<'a> {
    pub provider: &'a ProviderDefinition,
    pub guarantee: &'a GuaranteeCommitment,
    pub series: &'a ReceivableSeries,
    pub stream: &'a StreamState,
    pub now: u64,
}

/// What the book knows when a funding quote is offered.
#[derive(Clone, Copy, Debug)]
pub struct FundingBackingContext<'a> {
    pub provider: &'a ProviderDefinition,
    pub quote: &'a FundingQuote,
    pub series: &'a ReceivableSeries,
    pub stream: &'a StreamState,
    pub now: u64,
}

/// Everything an issuance binds, as the book sees it before it moves:
/// the current stream state, the successor state the issuance implies, the
/// artifacts it names, the subject binding of the line, and the book root
/// the witness must have been produced against.
#[derive(Clone, Copy, Debug)]
pub struct IssuanceContext<'a> {
    pub issuance: &'a ReceivableIssuance,
    pub series: &'a ReceivableSeries,
    pub stream: &'a StreamState,
    pub after_stream: &'a StreamState,
    pub credit: Option<&'a CreditDecision>,
    pub guarantee: Option<&'a GuaranteeCommitment>,
    pub funding: Option<&'a FundingQuote>,
    pub subject: Option<&'a SubjectBinding>,
    pub before_book_root: Commitment,
    pub now: u64,
}

/// A guarantor withdrawing an unbound guarantee; the witness must show the
/// rail released the backing hold.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseContext<'a> {
    pub release: &'a GuaranteeRelease,
    pub guarantee: &'a GuaranteeCommitment,
    pub series: &'a ReceivableSeries,
    pub stream: &'a StreamState,
    pub now: u64,
}

/// A claim against a bound guarantee after an attested default; the witness
/// must show the rail consumed the hold for this issuance and paid the
/// recovery recipient.
#[derive(Clone, Copy, Debug)]
pub struct ClaimContext<'a> {
    pub claim: &'a GuaranteeClaim,
    pub guarantee: &'a GuaranteeCommitment,
    pub issuance: &'a ReceivableIssuance,
    pub series: &'a ReceivableSeries,
    pub stream: &'a StreamState,
    pub credit: Option<&'a CreditDecision>,
    pub before_book_root: Commitment,
    pub now: u64,
}

/// The settlement and backing system the book records against.
///
/// `Witness` is what the rail needs beyond the artifact to verify a
/// settlement: the zkPI wire for zkFMI, an operator-signed confirmation for a
/// conventional system. The book never stores a witness; it stores the
/// [`SettlementEvidence`] the artifact carries, and the rail checks that the
/// witness is the thing that evidence names.
pub trait SettlementRail {
    type Witness;
    type Error: Display;

    fn rail_id(&self) -> RailId;

    /// The named facility and hold exist, are live until the guarantee's
    /// `valid_until`, belong to this provider's guarantee authority, and hold
    /// exactly the committed coverage for the stream's settlement asset.
    fn verify_guarantee_backing(
        &self,
        context: &GuaranteeBackingContext<'_>,
    ) -> Result<(), Self::Error>;

    /// The named reservation exists, is live, is in the stream's settlement
    /// asset and holds exactly the committed advance.
    fn verify_funding_backing(
        &self,
        context: &FundingBackingContext<'_>,
    ) -> Result<(), Self::Error>;

    /// The witness settles exactly this issuance: same receivable reference,
    /// same face value and owner, same artifacts, produced against the book
    /// root in the context, and its digests are the issuance's evidence.
    fn verify_issuance(
        &self,
        context: &IssuanceContext<'_>,
        witness: &Self::Witness,
    ) -> Result<(), Self::Error>;

    /// The witness is the rail's release of the guarantee's backing hold.
    fn verify_release(
        &self,
        context: &ReleaseContext<'_>,
        witness: &Self::Witness,
    ) -> Result<(), Self::Error>;

    /// The witness is the rail's consumption of the backing hold for this
    /// issuance and default, paying the claim's recovery recipient.
    fn verify_claim(
        &self,
        context: &ClaimContext<'_>,
        witness: &Self::Witness,
    ) -> Result<(), Self::Error>;
}

/// Verifies who stands behind an anonymous line.
pub trait QualificationPort {
    /// The holder's presentation: a DeKYX anonymous presentation, a signed
    /// qualification statement, whatever the port accepts.
    type Presentation;
    type Error: Display;

    /// Verifies `presentation` against the exact `request` the book built for
    /// one artifact, at `now`, and returns the binding the book will store.
    /// The port must refuse a presentation whose issuer is not the request's
    /// issuer provider, whose subject kind or namespace differ, or whose
    /// qualifications do not cover the request's.
    fn verify(
        &self,
        request: &QualificationRequest,
        presentation: &Self::Presentation,
        now: u64,
    ) -> Result<SubjectBinding, Self::Error>;
}

/// Checks the book itself makes of settlement evidence before any rail sees
/// it: the evidence names this rail, and its shape is complete.
pub(crate) fn evidence_names_rail<R: SettlementRail>(
    rail: &R,
    evidence: &SettlementEvidence,
) -> bool {
    evidence.is_well_formed() && evidence.rail_id == rail.rail_id()
}
