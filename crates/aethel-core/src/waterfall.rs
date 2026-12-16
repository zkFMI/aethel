//! Deterministic guarantee seniority (`FirstLoss` → `PariPassu` → `Excess`)
//! and post-claim subrogation / late-repayment waterfalls.
//!
//! All arithmetic uses checked integer math (`u128`) with exact pro-rata
//! largest-remainder allocation inside multi-guarantor tiers so zero base units
//! are ever lost to rounding.

use std::collections::BTreeSet;

use aethel_provider_sdk::LossLayer;
use aethel_types::{Identifier, ZERO};
use serde::{Deserialize, Serialize};

use crate::AethelError;

/// Canonical draw priority rank for [`LossLayer`]:
/// `FirstLoss` (0) absorbs loss first, then `PariPassu` (1), then `Excess` (2).
pub const fn loss_layer_rank(layer: LossLayer) -> u8 {
    match layer {
        LossLayer::FirstLoss => 0,
        LossLayer::PariPassu => 1,
        LossLayer::Excess => 2,
    }
}

/// Snapshot of one guarantee tranche participating in a stream or series stack.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GuaranteeTrancheState {
    pub guarantee_id: Identifier,
    pub guarantor_provider_id: Identifier,
    pub loss_layer: LossLayer,
    /// Undrawn guarantee coverage still available for default claims.
    pub remaining_capacity: u128,
    /// Cumulative claims already paid by this guarantor (eligible for subrogation).
    pub paid_claims: u128,
    /// Cumulative subrogation reimbursements already paid back to this guarantor
    /// across prior late-recovery rounds (`reimbursed_claims <= paid_claims`).
    #[serde(default)]
    pub reimbursed_claims: u128,
}

impl GuaranteeTrancheState {
    /// Unreimbursed subrogation claim balance still owed to this guarantor.
    pub fn remaining_subrogation_claim(&self) -> Result<u128, AethelError> {
        self.paid_claims
            .checked_sub(self.reimbursed_claims)
            .ok_or(AethelError::InvalidGuarantee)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClaimDrawAllocation {
    pub guarantee_id: Identifier,
    pub guarantor_provider_id: Identifier,
    pub loss_layer: LossLayer,
    pub draw_amount: u128,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LossAllocationPlan {
    pub draws: Vec<ClaimDrawAllocation>,
    pub total_drawn: u128,
    pub uncovered_shortfall: u128,
}

/// Priority rule for allocating late borrower repayments after guarantee claims.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubrogationPriority {
    /// Make the senior creditor whole for any uninsured residual loss first,
    /// then reimburse guarantors in reverse seniority (`Excess` → `PariPassu` → `FirstLoss`),
    /// returning any remaining surplus to the borrower/originator.
    CreditorMakeWholeFirst,
    /// Reimburse guarantors in reverse seniority (`Excess` → `PariPassu` → `FirstLoss`)
    /// first, then apply remaining recovery to uninsured creditor loss and borrower surplus.
    SeniorGuarantorFirst,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubrogationPayout {
    pub guarantee_id: Identifier,
    pub guarantor_provider_id: Identifier,
    pub loss_layer: LossLayer,
    pub reimbursement: u128,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SubrogationWaterfallPlan {
    pub creditor_make_whole: u128,
    pub guarantor_reimbursements: Vec<SubrogationPayout>,
    pub borrower_surplus: u128,
}

fn validate_tranches(tranches: &[GuaranteeTrancheState]) -> Result<(), AethelError> {
    let mut seen = BTreeSet::new();
    for t in tranches {
        if t.guarantee_id == ZERO
            || t.guarantor_provider_id == ZERO
            || t.reimbursed_claims > t.paid_claims
            || !seen.insert(t.guarantee_id)
        {
            return Err(AethelError::InvalidGuarantee);
        }
    }
    Ok(())
}

/// Exact integer pro-rata distribution with deterministic largest-remainder
/// tie-breaking by `guarantee_id`. Uses `u128` checked math and guarantees
/// `sum(allocations) == amount` whenever `amount <= sum(weights)`.
fn distribute_pro_rata(
    members: &[&GuaranteeTrancheState],
    weights: &[u128],
    amount: u128,
) -> Result<Vec<u128>, AethelError> {
    let total_weight = weights.iter().try_fold(0_u128, |acc, &w| {
        acc.checked_add(w).ok_or(AethelError::ArithmeticOverflow)
    })?;
    if amount == 0 || total_weight == 0 {
        return Ok(vec![0; members.len()]);
    }
    if amount >= total_weight {
        return Ok(weights.to_vec());
    }

    let mut shares = Vec::with_capacity(members.len());
    let mut remainders: Vec<(u128, Identifier, usize)> = Vec::with_capacity(members.len());
    let mut allocated = 0_u128;

    for (idx, (&tranche, &w)) in members.iter().zip(weights.iter()).enumerate() {
        // Compute floor(amount * w / total_weight) and remainder without overflowing u128
        // by falling back to 256-bit schoolbook split when product would overflow u128.
        let (q, rem) = mul_div_rem(amount, w, total_weight);
        shares.push(q);
        allocated = allocated
            .checked_add(q)
            .ok_or(AethelError::ArithmeticOverflow)?;
        remainders.push((rem, tranche.guarantee_id, idx));
    }

    let mut leftover = amount
        .checked_sub(allocated)
        .ok_or(AethelError::ArithmeticOverflow)?;
    // Highest remainder first; deterministic tie-break by smallest guarantee_id.
    remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for &(_, _, idx) in &remainders {
        if leftover == 0 {
            break;
        }
        if shares[idx] < weights[idx] {
            shares[idx] = shares[idx]
                .checked_add(1)
                .ok_or(AethelError::ArithmeticOverflow)?;
            leftover -= 1;
        }
    }
    Ok(shares)
}

/// Exact `(a * b) / d` and `(a * b) % d` for arbitrary `u128` where `d > 0` and
/// `a <= d` (so the quotient always fits in `u128`).
fn mul_div_rem(a: u128, b: u128, d: u128) -> (u128, u128) {
    if let Some(prod) = a.checked_mul(b) {
        return (prod / d, prod % d);
    }
    // Exact 256-bit product (hi, lo) = a * b
    let a_lo = a & 0xFFFF_FFFF_FFFF_FFFF;
    let a_hi = a >> 64;
    let b_lo = b & 0xFFFF_FFFF_FFFF_FFFF;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 & 0xFFFF_FFFF_FFFF_FFFF) + (p2 & 0xFFFF_FFFF_FFFF_FFFF);
    let lo = (p0 & 0xFFFF_FFFF_FFFF_FFFF) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);

    // Binary long division of 256-bit (hi, lo) by 128-bit d.
    let mut rem: u128 = 0;
    let mut quot: u128 = 0;
    for bit in (0..256).rev() {
        let next_bit = if bit >= 128 {
            (hi >> (bit - 128)) & 1
        } else {
            (lo >> bit) & 1
        };
        let overflow = (rem >> 127) != 0;
        rem = (rem << 1) | next_bit;
        if overflow || rem >= d {
            rem = rem.wrapping_sub(d);
            if bit < 128 {
                quot |= 1_u128 << bit;
            }
        }
    }
    (quot, rem)
}

/// Allocates a default shortfall strictly across guarantee tiers in seniority
/// order (`FirstLoss` → `PariPassu` → `Excess`), sharing draws proportionally
/// among guarantees within the same tier.
pub fn allocate_loss_waterfall(
    tranches: &[GuaranteeTrancheState],
    default_shortfall: u128,
) -> Result<LossAllocationPlan, AethelError> {
    validate_tranches(tranches)?;
    let mut remaining = default_shortfall;
    let mut draws = Vec::new();
    let mut total_drawn = 0_u128;

    for layer in [
        LossLayer::FirstLoss,
        LossLayer::PariPassu,
        LossLayer::Excess,
    ] {
        if remaining == 0 {
            break;
        }
        let mut tier: Vec<&GuaranteeTrancheState> = tranches
            .iter()
            .filter(|t| t.loss_layer == layer && t.remaining_capacity > 0)
            .collect();
        if tier.is_empty() {
            continue;
        }
        tier.sort_by_key(|t| t.guarantee_id);
        let weights: Vec<u128> = tier.iter().map(|t| t.remaining_capacity).collect();
        let tier_cap = weights.iter().try_fold(0_u128, |acc, &w| {
            acc.checked_add(w).ok_or(AethelError::ArithmeticOverflow)
        })?;
        let draw_for_tier = remaining.min(tier_cap);
        let shares = distribute_pro_rata(&tier, &weights, draw_for_tier)?;
        for (tranche, share) in tier.into_iter().zip(shares) {
            if share > 0 {
                draws.push(ClaimDrawAllocation {
                    guarantee_id: tranche.guarantee_id,
                    guarantor_provider_id: tranche.guarantor_provider_id,
                    loss_layer: tranche.loss_layer,
                    draw_amount: share,
                });
                total_drawn = total_drawn
                    .checked_add(share)
                    .ok_or(AethelError::ArithmeticOverflow)?;
            }
        }
        remaining = remaining
            .checked_sub(draw_for_tier)
            .ok_or(AethelError::ArithmeticOverflow)?;
    }

    Ok(LossAllocationPlan {
        draws,
        total_drawn,
        uncovered_shortfall: remaining,
    })
}

/// Verifies that drawing `requested_draw` against `target_guarantee_id` respects
/// `loss_layer` seniority: no more-junior layer (`FirstLoss` before `PariPassu`,
/// `PariPassu` before `Excess`) may still hold undrawn capacity.
pub fn verify_claim_respects_seniority(
    tranches: &[GuaranteeTrancheState],
    target_guarantee_id: &Identifier,
    requested_draw: u128,
) -> Result<(), AethelError> {
    validate_tranches(tranches)?;
    if requested_draw == 0 {
        return Err(AethelError::InvalidGuaranteeClaim);
    }
    let target = tranches
        .iter()
        .find(|t| t.guarantee_id == *target_guarantee_id)
        .ok_or(AethelError::UnknownGuarantee)?;
    if requested_draw > target.remaining_capacity {
        return Err(AethelError::InvalidGuaranteeClaim);
    }
    let target_rank = loss_layer_rank(target.loss_layer);
    if tranches
        .iter()
        .any(|t| loss_layer_rank(t.loss_layer) < target_rank && t.remaining_capacity > 0)
    {
        return Err(AethelError::SeniorityViolation);
    }
    Ok(())
}

/// Allocates a late borrower repayment (`late_recovery_amount`) after guarantee
/// claims have been paid. Guarantors are reimbursed strictly in reverse
/// seniority (`Excess` → `PariPassu` → `FirstLoss`) up to their `paid_claims`,
/// sharing proportionally within any tier.
pub fn allocate_subrogation_recovery(
    tranches: &[GuaranteeTrancheState],
    uncovered_creditor_loss: u128,
    late_recovery_amount: u128,
    priority: SubrogationPriority,
) -> Result<SubrogationWaterfallPlan, AethelError> {
    validate_tranches(tranches)?;
    let mut remaining = late_recovery_amount;
    let mut creditor_make_whole = 0_u128;
    let mut reimbursements = Vec::new();

    if priority == SubrogationPriority::CreditorMakeWholeFirst && remaining > 0 {
        let to_creditor = remaining.min(uncovered_creditor_loss);
        creditor_make_whole = to_creditor;
        remaining -= to_creditor;
    }

    // Reverse seniority: Excess is reimbursed first, then PariPassu, then FirstLoss.
    for layer in [
        LossLayer::Excess,
        LossLayer::PariPassu,
        LossLayer::FirstLoss,
    ] {
        if remaining == 0 {
            break;
        }
        let mut tier: Vec<&GuaranteeTrancheState> = tranches
            .iter()
            .filter(|t| t.loss_layer == layer && t.paid_claims > t.reimbursed_claims)
            .collect();
        if tier.is_empty() {
            continue;
        }
        tier.sort_by_key(|t| t.guarantee_id);
        let weights: Vec<u128> = tier
            .iter()
            .map(|t| t.remaining_subrogation_claim())
            .collect::<Result<Vec<_>, _>>()?;
        let tier_owed = weights.iter().try_fold(0_u128, |acc, &w| {
            acc.checked_add(w).ok_or(AethelError::ArithmeticOverflow)
        })?;
        let pay_tier = remaining.min(tier_owed);
        let shares = distribute_pro_rata(&tier, &weights, pay_tier)?;
        for (tranche, share) in tier.into_iter().zip(shares) {
            if share > 0 {
                reimbursements.push(SubrogationPayout {
                    guarantee_id: tranche.guarantee_id,
                    guarantor_provider_id: tranche.guarantor_provider_id,
                    loss_layer: tranche.loss_layer,
                    reimbursement: share,
                });
            }
        }
        remaining = remaining
            .checked_sub(pay_tier)
            .ok_or(AethelError::ArithmeticOverflow)?;
    }

    if priority == SubrogationPriority::SeniorGuarantorFirst && remaining > 0 {
        let to_creditor = remaining.min(uncovered_creditor_loss);
        creditor_make_whole = to_creditor;
        remaining -= to_creditor;
    }

    Ok(SubrogationWaterfallPlan {
        creditor_make_whole,
        guarantor_reimbursements: reimbursements,
        borrower_surplus: remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> Identifier {
        [b; 32]
    }

    #[test]
    fn loss_allocation_respects_seniority_and_pro_rata_pari_passu() {
        let tranches = vec![
            GuaranteeTrancheState {
                guarantee_id: id(1),
                guarantor_provider_id: id(11),
                loss_layer: LossLayer::Excess,
                remaining_capacity: 500,
                paid_claims: 0,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(2),
                guarantor_provider_id: id(12),
                loss_layer: LossLayer::FirstLoss,
                remaining_capacity: 200,
                paid_claims: 0,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(3),
                guarantor_provider_id: id(13),
                loss_layer: LossLayer::PariPassu,
                remaining_capacity: 100,
                paid_claims: 0,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(4),
                guarantor_provider_id: id(14),
                loss_layer: LossLayer::PariPassu,
                remaining_capacity: 200,
                paid_claims: 0,
                reimbursed_claims: 0,
            },
        ];

        // Trying to draw Excess or PariPassu while FirstLoss has capacity MUST fail!
        assert_eq!(
            verify_claim_respects_seniority(&tranches, &id(1), 50),
            Err(AethelError::SeniorityViolation)
        );
        assert_eq!(
            verify_claim_respects_seniority(&tranches, &id(3), 50),
            Err(AethelError::SeniorityViolation)
        );
        assert!(verify_claim_respects_seniority(&tranches, &id(2), 200).is_ok());

        // Shortfall of 300: 200 from FirstLoss, then 100 split 1:2 across PariPassu (33 + 67 = 100), 0 from Excess!
        let plan = allocate_loss_waterfall(&tranches, 300).unwrap();
        assert_eq!(plan.total_drawn, 300);
        assert_eq!(plan.uncovered_shortfall, 0);
        assert_eq!(plan.draws.len(), 3);
        assert_eq!(
            (plan.draws[0].guarantee_id, plan.draws[0].draw_amount),
            (id(2), 200)
        );
        assert_eq!(
            (plan.draws[1].guarantee_id, plan.draws[1].draw_amount),
            (id(3), 33)
        );
        assert_eq!(
            (plan.draws[2].guarantee_id, plan.draws[2].draw_amount),
            (id(4), 67)
        );

        // Shortfall of 1200 exhausts all 1000 across all 3 layers leaving 200 uncovered.
        let full = allocate_loss_waterfall(&tranches, 1_200).unwrap();
        assert_eq!(full.total_drawn, 1_000);
        assert_eq!(full.uncovered_shortfall, 200);
    }

    #[test]
    fn subrogation_reimburses_in_reverse_seniority_and_conserves_recovery() {
        let post_claim = vec![
            GuaranteeTrancheState {
                guarantee_id: id(2),
                guarantor_provider_id: id(12),
                loss_layer: LossLayer::FirstLoss,
                remaining_capacity: 0,
                paid_claims: 200,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(3),
                guarantor_provider_id: id(13),
                loss_layer: LossLayer::PariPassu,
                remaining_capacity: 0,
                paid_claims: 100,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(4),
                guarantor_provider_id: id(14),
                loss_layer: LossLayer::PariPassu,
                remaining_capacity: 0,
                paid_claims: 200,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(1),
                guarantor_provider_id: id(11),
                loss_layer: LossLayer::Excess,
                remaining_capacity: 0,
                paid_claims: 500,
                reimbursed_claims: 0,
            },
        ];

        // Late repayment of 850 with 200 uncovered creditor loss under CreditorMakeWholeFirst:
        // 200 -> creditor, 500 -> Excess, remaining 150 split 1:2 across PariPassu (50 + 100), 0 -> FirstLoss, 0 -> borrower.
        let sub = allocate_subrogation_recovery(
            &post_claim,
            200,
            850,
            SubrogationPriority::CreditorMakeWholeFirst,
        )
        .unwrap();
        assert_eq!(sub.creditor_make_whole, 200);
        assert_eq!(sub.borrower_surplus, 0);
        assert_eq!(sub.guarantor_reimbursements.len(), 3);
        assert_eq!(
            (
                sub.guarantor_reimbursements[0].guarantee_id,
                sub.guarantor_reimbursements[0].reimbursement
            ),
            (id(1), 500)
        );
        assert_eq!(
            (
                sub.guarantor_reimbursements[1].guarantee_id,
                sub.guarantor_reimbursements[1].reimbursement
            ),
            (id(3), 50)
        );
        assert_eq!(
            (
                sub.guarantor_reimbursements[2].guarantee_id,
                sub.guarantor_reimbursements[2].reimbursement
            ),
            (id(4), 100)
        );

        // Full recovery of 1300 reimburses creditor (200) + all guarantors (1000) + borrower surplus (100).
        let full_sub = allocate_subrogation_recovery(
            &post_claim,
            200,
            1_300,
            SubrogationPriority::CreditorMakeWholeFirst,
        )
        .unwrap();
        assert_eq!(full_sub.creditor_make_whole, 200);
        let total_reimb: u128 = full_sub
            .guarantor_reimbursements
            .iter()
            .map(|r| r.reimbursement)
            .sum();
        assert_eq!(total_reimb, 1_000);
        assert_eq!(full_sub.borrower_surplus, 100);
    }

    #[test]
    fn multi_round_subrogation_tracks_reimbursed_claims_without_overpaying() {
        let mut tranches = vec![
            GuaranteeTrancheState {
                guarantee_id: id(1),
                guarantor_provider_id: id(11),
                loss_layer: LossLayer::Excess,
                remaining_capacity: 0,
                paid_claims: 500,
                reimbursed_claims: 0,
            },
            GuaranteeTrancheState {
                guarantee_id: id(2),
                guarantor_provider_id: id(12),
                loss_layer: LossLayer::FirstLoss,
                remaining_capacity: 0,
                paid_claims: 200,
                reimbursed_claims: 0,
            },
        ];

        // Round 1: 300 recovered -> Excess gets 300, leaving 200 owed to Excess.
        let r1 = allocate_subrogation_recovery(
            &tranches,
            0,
            300,
            SubrogationPriority::CreditorMakeWholeFirst,
        )
        .unwrap();
        assert_eq!(r1.guarantor_reimbursements.len(), 1);
        assert_eq!(r1.guarantor_reimbursements[0].guarantee_id, id(1));
        assert_eq!(r1.guarantor_reimbursements[0].reimbursement, 300);
        tranches[0].reimbursed_claims += 300;

        // Round 2: 350 recovered -> Excess gets remaining 200 (never overpaid!), FirstLoss gets 150.
        let r2 = allocate_subrogation_recovery(
            &tranches,
            0,
            350,
            SubrogationPriority::CreditorMakeWholeFirst,
        )
        .unwrap();
        assert_eq!(r2.guarantor_reimbursements.len(), 2);
        assert_eq!(
            (
                r2.guarantor_reimbursements[0].guarantee_id,
                r2.guarantor_reimbursements[0].reimbursement
            ),
            (id(1), 200)
        );
        assert_eq!(
            (
                r2.guarantor_reimbursements[1].guarantee_id,
                r2.guarantor_reimbursements[1].reimbursement
            ),
            (id(2), 150)
        );
        assert_eq!(r2.borrower_surplus, 0);
        tranches[0].reimbursed_claims += 200;
        tranches[1].reimbursed_claims += 150;

        // Round 3: 100 recovered -> FirstLoss gets remaining 50, borrower surplus gets 50.
        let r3 = allocate_subrogation_recovery(
            &tranches,
            0,
            100,
            SubrogationPriority::CreditorMakeWholeFirst,
        )
        .unwrap();
        assert_eq!(r3.guarantor_reimbursements.len(), 1);
        assert_eq!(r3.guarantor_reimbursements[0].guarantee_id, id(2));
        assert_eq!(r3.guarantor_reimbursements[0].reimbursement, 50);
        assert_eq!(r3.borrower_surplus, 50);

        // Over-reimbursed input state must be rejected.
        tranches[0].reimbursed_claims = 501;
        assert_eq!(
            allocate_subrogation_recovery(
                &tranches,
                0,
                10,
                SubrogationPriority::CreditorMakeWholeFirst,
            ),
            Err(AethelError::InvalidGuarantee)
        );
    }
}
