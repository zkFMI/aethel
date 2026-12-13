//! Non-custodial EVM stablecoin [`aethel_core::SettlementRail`] for Aethel.

#![forbid(unsafe_code)]

mod rail;
mod records;

pub use rail::EvmStablecoinRail;
pub use records::{
    sign, EvmActionAttestation, EvmRailError, EvmSettledAction, EvmStablecoinRailSnapshot,
    EvmStablecoinWitness, HoldRecord, HoldStatus, OperatorStatus, PqOperator, RecordHold,
    RecordReservation, RegisterPqOperator, ReservationRecord, ReservationStatus,
    SettlementSyncStatus, VerifiedOnChainProof,
};
