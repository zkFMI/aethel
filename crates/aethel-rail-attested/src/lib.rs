//! A settlement rail, and a qualification port, whose evidence is a signed
//! attestation from an operator the deployment trusts.
//!
//! This is the shape a conventional deployment takes: a bank's core system,
//! an accounting ledger or a registrar holds the money, the guarantee lines
//! and the reservations, and its integration signs what it did. Aethel keeps
//! the receivable's meaning; the operator's signature is the evidence that the
//! rail moved value or reserved it. Nothing here is zero-knowledge and nothing
//! here is zkFMI. It is the second implementation of the ports that keeps the
//! first one (zkFMI) honest.
//!
//! The rail state ([`AttestedRail`]) is persisted by the host next to the
//! Aethel book. Operator-signed records advance it; the book's port calls read
//! it. The host applies an attestation to the rail first and calls the book
//! second, so a refusal from either leaves the pair consistent when the host
//! rolls back its copy.

#![forbid(unsafe_code)]

mod qualification;
mod rail;

pub use qualification::{
    request_digest, AttestedQualification, IssuerKey, QualificationAttestation, QualificationError,
    RegisterIssuerKey,
};
pub use rail::sign;
pub use rail::{
    attested_rail_id, AttestedRail, HoldRecord, HoldStatus, Operator, OperatorStatus, RailError,
    RecordHold, RecordReservation, RegisterOperator, ReservationRecord, ReservationStatus,
    SettledAction, SettlementAttestation,
};
