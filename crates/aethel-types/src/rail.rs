//! Rail-neutral evidence and backing records.
//!
//! A *rail* is the external system that holds value for Aethel: the settlement
//! ledger that moves cash and receivable units, the facility that backs a
//! guarantee, the reservation that backs a funding quote. zkFMI (zkPI, DeFMI
//! and DeCCP) is one rail; a conventional settlement system that returns
//! signed confirmations is another. Aethel's book stores only what these
//! records carry: identifiers and digests. What they mean, and whether they
//! are genuine, is decided by the rail port the book is called with.

use serde::{Deserialize, Serialize};

use crate::{Commitment, Identifier, ZERO};

/// Identifies one rail. A rail chooses its own domain-separated digest and
/// keeps it stable; a record that names another rail is refused by the port.
pub type RailId = Identifier;

/// The rail's evidence that value moved for one Aethel action.
///
/// `instruction_digest` names the rail's instruction (a zkPI wire digest, a
/// transfer order), `settlement_digest` the finalized settlement the rail
/// reports, and `proof_digest` any relation proof the rail attaches. Which of
/// the optional parts a rail requires is the rail's rule, checked by its port.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementEvidence {
    pub rail_id: RailId,
    pub instruction_digest: Commitment,
    pub settlement_digest: Commitment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_digest: Option<Commitment>,
}

impl SettlementEvidence {
    /// Shape only: a rail, an instruction and a settlement are always named;
    /// a proof, when present, is not the zero digest.
    pub fn is_well_formed(&self) -> bool {
        ![
            self.rail_id,
            self.instruction_digest,
            self.settlement_digest,
        ]
        .contains(&ZERO)
            && self.proof_digest != Some(ZERO)
    }
}

/// The facility and the reservation under it that back one guarantee.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeBacking {
    pub rail_id: RailId,
    pub facility_id: Identifier,
    pub hold_id: Identifier,
}

impl GuaranteeBacking {
    pub fn is_well_formed(&self) -> bool {
        ![self.rail_id, self.facility_id, self.hold_id].contains(&ZERO)
    }
}

/// The asset and the reservation that back one funding quote.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FundingBacking {
    pub rail_id: RailId,
    pub asset_id: Identifier,
    pub reservation_id: Identifier,
}

impl FundingBacking {
    pub fn is_well_formed(&self) -> bool {
        ![self.rail_id, self.asset_id, self.reservation_id].contains(&ZERO)
    }
}

/// The identity under which a guarantor is registered at its rail. A
/// provider that holds the guarantor capability must name one; the rail port
/// checks that it is live and that it is this provider's.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeAuthority {
    pub rail_id: RailId,
    pub authority_id: Identifier,
}

impl GuaranteeAuthority {
    pub fn is_well_formed(&self) -> bool {
        ![self.rail_id, self.authority_id].contains(&ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_requires_rail_instruction_and_settlement() {
        let good = SettlementEvidence {
            rail_id: [1; 32],
            instruction_digest: [2; 32],
            settlement_digest: [3; 32],
            proof_digest: None,
        };
        assert!(good.is_well_formed());
        assert!(!SettlementEvidence {
            rail_id: ZERO,
            ..good.clone()
        }
        .is_well_formed());
        assert!(!SettlementEvidence {
            proof_digest: Some(ZERO),
            ..good.clone()
        }
        .is_well_formed());
        let encoded = serde_json::to_string(&good).unwrap();
        assert!(!encoded.contains("proofDigest"));
        assert_eq!(
            serde_json::from_str::<SettlementEvidence>(&encoded).unwrap(),
            good
        );
    }

    #[test]
    fn backings_name_every_part() {
        assert!(GuaranteeBacking {
            rail_id: [1; 32],
            facility_id: [2; 32],
            hold_id: [3; 32]
        }
        .is_well_formed());
        assert!(!FundingBacking {
            rail_id: [1; 32],
            asset_id: ZERO,
            reservation_id: [3; 32]
        }
        .is_well_formed());
        assert!(!GuaranteeAuthority {
            rail_id: [1; 32],
            authority_id: ZERO
        }
        .is_well_formed());
    }
}
