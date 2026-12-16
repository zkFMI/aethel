use super::*;
use crate::onchain_servicing::{prove_amount_pqc, prove_funding_difference_pqc};
use zkfmi_crypto::{
    backend::MlDsa65Signer, commitment::HashOpening, suite::Version, traits::Signer as _,
};

fn clone_opening(value: u64) -> (AmountOpening, AmountOpening) {
    let salt = HashOpening::generate().unwrap();
    let copy = HashOpening::from_secret_bytes(*salt.secret_bytes());
    (
        AmountOpening::new(value, salt),
        AmountOpening::new(value, copy),
    )
}

fn clone_opening_3(value: u64) -> (AmountOpening, AmountOpening, AmountOpening) {
    let salt = HashOpening::generate().unwrap();
    let b = *salt.secret_bytes();
    (
        AmountOpening::new(value, salt),
        AmountOpening::new(value, HashOpening::from_secret_bytes(b)),
        AmountOpening::new(value, HashOpening::from_secret_bytes(b)),
    )
}

#[test]
fn full_pqc_aethel_lifecycle_fund_service_shortfall_claim_and_refund() {
    let policy = DeploymentCryptoPolicy {
        version: Version::V1,
        deployment_id: "aethel-full-pqc-e2e".to_owned(),
        mode: PqcMode::On,
    };
    let mut pqc = PqcLedgerState::default();
    let guarantor_acct = [0x11; 32];
    let payee_acct = [0x22; 32];
    let guarantee_1 = [0x33; 32];
    let guarantee_2 = [0x34; 32];
    let stream_id = [0x44; 32];
    let creditor = [0x55; 32];

    let guarantor_signer = MlDsa65Signer::generate().unwrap();
    let creditor_signer = MlDsa65Signer::generate().unwrap();
    pqc.register_owner_pq_key(guarantor_acct, guarantor_signer.public_key());
    pqc.register_owner_pq_key(creditor, creditor_signer.public_key());

    // Initial balances: guarantor = 500_000, payee = 10_000.
    let (g_bal_0, g_bal_0_f) = clone_opening(500_000);
    let g_bal_0_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: guarantor_acct,
        sequence: 0,
    })
    .unwrap();
    pqc.set_account_balance(
        guarantor_acct,
        g_bal_0.commit(&policy, &g_bal_0_ctx).unwrap().0,
    );

    let (p_bal_0, p_bal_0_c) = clone_opening(10_000);
    let p_bal_0_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: payee_acct,
        sequence: 0,
    })
    .unwrap();
    pqc.set_account_balance(payee_acct, p_bal_0.commit(&policy, &p_bal_0_ctx).unwrap().0);

    // 1. Fund guarantee_1 bound permanently to (stream_id, payee_acct).
    let (cov_1, cov_1_claim) = clone_opening(100_000);
    let (g_bal_1, g_bal_1_next) = clone_opening(400_000);
    let (_, cov_1_range) = prove_amount_pqc(
        &policy,
        AmountPurpose::GuaranteeCoverage {
            guarantee_id: guarantee_1,
        },
        &cov_1,
    )
    .unwrap();
    let (_, g_bal_1_range) = prove_amount_pqc(
        &policy,
        AmountPurpose::AccountBalance {
            account: guarantor_acct,
            sequence: 1,
        },
        &g_bal_1,
    )
    .unwrap();
    let (_, cov_1_comm, g_bal_1_comm, diff_1) = prove_funding_difference_pqc(
        &policy,
        guarantor_acct,
        0,
        guarantee_1,
        g_bal_0_f,
        cov_1,
        g_bal_1,
    )
    .unwrap();
    pqc.set_guarantee_coverage(guarantee_1, cov_1_comm.0);
    let fund_stmt = [0xA1; 32];
    let fund_sig = guarantor_signer
        .sign(KeyPurpose::SettlementInstruction, &fund_stmt)
        .unwrap();
    apply_pqc_funding(
        Some(&policy),
        &mut pqc,
        guarantee_1,
        stream_id,
        guarantor_acct,
        payee_acct,
        fund_stmt,
        &fund_sig,
        g_bal_1_comm.0,
        &g_bal_1_range,
        &cov_1_range,
        &diff_1,
    )
    .unwrap();
    assert_eq!(pqc.account_sequence(&guarantor_acct), 1);

    // 2. Register servicing terms (due = 80_000 at t = 1_000); on-chain computes guaranteed-zero paid/recovered.
    let (due_open, due_sf, due_cap) = clone_opening_3(80_000);
    let due_ctx = installment_due_ctx(&stream_id, 1);
    let due_comm = due_open.commit(&policy, &due_ctx).unwrap();
    let due_proof = prove_range(
        DEFAULT_PQC_PROOF_LEVEL,
        &RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(due_ctx, due_comm),
            bit_width: 64,
        },
        &due_open,
    )
    .unwrap();
    let paid_0_salt = HashOpening::generate().unwrap();
    let paid_0_salt_bytes = *paid_0_salt.secret_bytes();
    let paid_0_pay = AmountOpening::new(0, paid_0_salt);
    let paid_0_comm = paid_0_pay
        .commit(&policy, &installment_paid_ctx(&stream_id, 1, 0))
        .unwrap();
    let rec_0_salt = HashOpening::generate().unwrap();
    let rec_0_salt_bytes = *rec_0_salt.secret_bytes();
    apply_pqc_servicing(
        Some(&policy),
        &mut pqc,
        PqcServicingAction::RegisterTerms {
            stream_id,
            creditor_provider: creditor,
            due_dates: vec![1_000],
            due_commitments: vec![due_comm.0.to_vec()],
            due_proofs: vec![due_proof],
            zero_paid_salts: vec![paid_0_salt_bytes.to_vec()],
            zero_recovered_salts: vec![rec_0_salt_bytes.to_vec()],
        },
        500,
    )
    .unwrap();

    // 3. Post partial payment of 20_000 authorized by registered creditor ML-DSA-65 signature.
    let pay_delta = AmountOpening::generate(20_000).unwrap();
    let (paid_1, paid_1_sf, paid_1_cap) = clone_opening_3(20_000);
    let pay_ctx = installment_payment_delta_ctx(&stream_id, 1, 1);
    let pay_comm = pay_delta.commit(&policy, &pay_ctx).unwrap();
    let pay_range = prove_range(
        DEFAULT_PQC_PROOF_LEVEL,
        &RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(pay_ctx, pay_comm),
            bit_width: 64,
        },
        &pay_delta,
    )
    .unwrap();
    let paid_1_ctx = installment_paid_ctx(&stream_id, 1, 1);
    let paid_1_comm = paid_1.commit(&policy, &paid_1_ctx).unwrap();
    let pay_sum = prove_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: policy.clone(),
            inputs: vec![
                CommittedValue::new(installment_paid_ctx(&stream_id, 1, 0), paid_0_comm),
                CommittedValue::new(pay_ctx, pay_comm),
            ],
            outputs: vec![CommittedValue::new(paid_1_ctx, paid_1_comm)],
        },
        &BalanceWitness {
            inputs: vec![paid_0_pay, pay_delta],
            outputs: vec![paid_1],
        },
    )
    .unwrap();
    let pay_sig_msg =
        creditor_payment_signing_message(&stream_id, 1, 1, &pay_comm.0, &paid_1_comm.0);
    // Forged signature (guarantor instead of creditor) must fail.
    let bad_pay_sig = guarantor_signer
        .sign(KeyPurpose::SettlementInstruction, &pay_sig_msg)
        .unwrap();
    assert!(apply_pqc_servicing(
        Some(&policy),
        &mut pqc,
        PqcServicingAction::PostPayment {
            stream_id,
            installment: 1,
            payment_commitment: pay_comm.0.to_vec(),
            new_paid_commitment: paid_1_comm.0.to_vec(),
            payment_range_proof: pay_range.clone(),
            sum_balance_proof: pay_sum.clone(),
            creditor_pq_signature: bad_pay_sig,
        },
        900,
    )
    .is_err());

    let creditor_pay_sig = creditor_signer
        .sign(KeyPurpose::SettlementInstruction, &pay_sig_msg)
        .unwrap();
    apply_pqc_servicing(
        Some(&policy),
        &mut pqc,
        PqcServicingAction::PostPayment {
            stream_id,
            installment: 1,
            payment_commitment: pay_comm.0.to_vec(),
            new_paid_commitment: paid_1_comm.0.to_vec(),
            payment_range_proof: pay_range,
            sum_balance_proof: pay_sum,
            creditor_pq_signature: creditor_pay_sig,
        },
        900,
    )
    .unwrap();

    // 4. Assess shortfall at t = 1_500 (> 1_000): 20_000 + 1 + 59_999 == 80_000.
    let unit_salt = HashOpening::generate().unwrap();
    let unit_salt_bytes = *unit_salt.secret_bytes();
    let unit_open = AmountOpening::new(1, unit_salt);
    let unit_ctx = installment_unit_ctx(&stream_id, 1, 1_500);
    let unit_comm = unit_open.commit(&policy, &unit_ctx).unwrap();
    let sf_open = AmountOpening::generate(59_999).unwrap();
    let sf_ctx = installment_shortfall_ctx(&stream_id, 1, 1_500);
    let sf_comm = sf_open.commit(&policy, &sf_ctx).unwrap();
    let sf_range = prove_range(
        DEFAULT_PQC_PROOF_LEVEL,
        &RangeStatement {
            policy: policy.clone(),
            target: CommittedValue::new(sf_ctx, sf_comm),
            bit_width: 64,
        },
        &sf_open,
    )
    .unwrap();
    let sf_bal = prove_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: policy.clone(),
            inputs: vec![
                CommittedValue::new(paid_1_ctx, paid_1_comm),
                CommittedValue::new(unit_ctx, unit_comm),
                CommittedValue::new(sf_ctx, sf_comm),
            ],
            outputs: vec![CommittedValue::new(due_ctx, due_comm)],
        },
        &BalanceWitness {
            inputs: vec![paid_1_sf, unit_open, sf_open],
            outputs: vec![due_sf],
        },
    )
    .unwrap();
    apply_pqc_servicing(
        Some(&policy),
        &mut pqc,
        PqcServicingAction::AssessShortfall {
            stream_id,
            installment: 1,
            evaluated_at: 1_500,
            unit_one_salt: unit_salt_bytes.to_vec(),
            shortfall_minus_one_commitment: sf_comm.0.to_vec(),
            shortfall_range_proof: sf_range,
            shortfall_balance_proof: sf_bal,
        },
        1_500,
    )
    .unwrap();

    // 5. Claim 60_000 using operation_id (non-circular!), bounded by BOTH coverage (100_000)
    //    AND shortfall (paid 20_000 + claim 60_000 + debt_rem 0 == due 80_000).
    let claim_op_id = [0xB1; 32];
    let (claim_open_d, claim_open_cap, claim_open_c) = clone_opening_3(60_000);
    let unused_open = AmountOpening::generate(40_000).unwrap();
    let debt_rem_open = AmountOpening::generate(0).unwrap();
    let cov_1_ctx = pqc_amount_context(AmountPurpose::GuaranteeCoverage {
        guarantee_id: guarantee_1,
    })
    .unwrap();
    let claim_ctx = claim_amount_ctx(&guarantee_1, &claim_op_id);
    let unused_ctx = claim_unused_ctx(&guarantee_1, &claim_op_id);
    let debt_rem_ctx = claim_debt_remainder_ctx(&stream_id, 1, &claim_op_id);
    let claim_comm = claim_open_d.commit(&policy, &claim_ctx).unwrap();
    let unused_comm = unused_open.commit(&policy, &unused_ctx).unwrap();
    let debt_rem_comm = debt_rem_open.commit(&policy, &debt_rem_ctx).unwrap();
    let cov_diff = prove_difference(
        DEFAULT_PQC_PROOF_LEVEL,
        &DifferenceStatement {
            policy: policy.clone(),
            before: CommittedValue::new(cov_1_ctx, cov_1_comm),
            delta: CommittedValue::new(claim_ctx, claim_comm),
            after: CommittedValue::new(unused_ctx, unused_comm),
        },
        &DifferenceWitness {
            before: cov_1_claim,
            delta: claim_open_d,
            after: unused_open,
        },
    )
    .unwrap();
    let debt_cap = prove_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: policy.clone(),
            inputs: vec![
                CommittedValue::new(paid_1_ctx, paid_1_comm),
                CommittedValue::new(claim_ctx, claim_comm),
                CommittedValue::new(debt_rem_ctx, debt_rem_comm),
            ],
            outputs: vec![CommittedValue::new(due_ctx, due_comm)],
        },
        &BalanceWitness {
            inputs: vec![paid_1_cap, claim_open_cap, debt_rem_open],
            outputs: vec![due_cap],
        },
    )
    .unwrap();
    let p_bal_1 = AmountOpening::generate(70_000).unwrap();
    let p_bal_1_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: payee_acct,
        sequence: 1,
    })
    .unwrap();
    let p_bal_1_comm = p_bal_1.commit(&policy, &p_bal_1_ctx).unwrap();
    let payee_credit = prove_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: policy.clone(),
            inputs: vec![
                CommittedValue::new(
                    p_bal_0_ctx,
                    HashCommitment(pqc.account_balance(&payee_acct).unwrap()),
                ),
                CommittedValue::new(claim_ctx, claim_comm),
            ],
            outputs: vec![CommittedValue::new(p_bal_1_ctx, p_bal_1_comm)],
        },
        &BalanceWitness {
            inputs: vec![p_bal_0_c, claim_open_c],
            outputs: vec![p_bal_1],
        },
    )
    .unwrap();

    // Diverting claim to an unrelated payee or stream must fail.
    assert!(apply_pqc_claim(
        Some(&policy),
        &mut pqc,
        claim_op_id,
        guarantee_1,
        stream_id,
        1,
        [0x99; 32],
        claim_comm.0,
        unused_comm.0,
        &cov_diff,
        debt_rem_comm.0,
        &debt_cap,
        p_bal_1_comm.0,
        &payee_credit,
    )
    .is_err());

    apply_pqc_claim(
        Some(&policy),
        &mut pqc,
        claim_op_id,
        guarantee_1,
        stream_id,
        1,
        payee_acct,
        claim_comm.0,
        unused_comm.0,
        &cov_diff,
        debt_rem_comm.0,
        &debt_cap,
        p_bal_1_comm.0,
        &payee_credit,
    )
    .unwrap();
    assert_eq!(pqc.account_sequence(&payee_acct), 1);
    assert_eq!(pqc.account_balance(&payee_acct).unwrap(), p_bal_1_comm.0);

    // 6. Fund guarantee_2 (50_000 -> 350_000) and then Refund it back (350_000 + 50_000 -> 400_000).
    let (cov_2, cov_2_ref) = clone_opening(50_000);
    let (g_bal_2, g_bal_2_ref) = clone_opening(350_000);
    let (_, cov_2_range) = prove_amount_pqc(
        &policy,
        AmountPurpose::GuaranteeCoverage {
            guarantee_id: guarantee_2,
        },
        &cov_2,
    )
    .unwrap();
    let (_, g_bal_2_range) = prove_amount_pqc(
        &policy,
        AmountPurpose::AccountBalance {
            account: guarantor_acct,
            sequence: 2,
        },
        &g_bal_2,
    )
    .unwrap();
    let (_, cov_2_comm, g_bal_2_comm, diff_2) = prove_funding_difference_pqc(
        &policy,
        guarantor_acct,
        1,
        guarantee_2,
        g_bal_1_next,
        cov_2,
        g_bal_2,
    )
    .unwrap();
    pqc.set_guarantee_coverage(guarantee_2, cov_2_comm.0);
    let fund_2_stmt = [0xA2; 32];
    let fund_2_sig = guarantor_signer
        .sign(KeyPurpose::SettlementInstruction, &fund_2_stmt)
        .unwrap();
    apply_pqc_funding(
        Some(&policy),
        &mut pqc,
        guarantee_2,
        stream_id,
        guarantor_acct,
        payee_acct,
        fund_2_stmt,
        &fund_2_sig,
        g_bal_2_comm.0,
        &g_bal_2_range,
        &cov_2_range,
        &diff_2,
    )
    .unwrap();
    assert_eq!(pqc.account_sequence(&guarantor_acct), 2);

    let g_bal_3 = AmountOpening::generate(400_000).unwrap();
    let g_bal_3_ctx = pqc_amount_context(AmountPurpose::AccountBalance {
        account: guarantor_acct,
        sequence: 3,
    })
    .unwrap();
    let g_bal_3_comm = g_bal_3.commit(&policy, &g_bal_3_ctx).unwrap();
    let refund_proof = prove_balance(
        DEFAULT_PQC_PROOF_LEVEL,
        &BalanceStatement {
            policy: policy.clone(),
            inputs: vec![
                CommittedValue::new(
                    pqc_amount_context(AmountPurpose::AccountBalance {
                        account: guarantor_acct,
                        sequence: 2,
                    })
                    .unwrap(),
                    g_bal_2_comm,
                ),
                CommittedValue::new(
                    pqc_amount_context(AmountPurpose::GuaranteeCoverage {
                        guarantee_id: guarantee_2,
                    })
                    .unwrap(),
                    cov_2_comm,
                ),
            ],
            outputs: vec![CommittedValue::new(g_bal_3_ctx, g_bal_3_comm)],
        },
        &BalanceWitness {
            inputs: vec![g_bal_2_ref, cov_2_ref],
            outputs: vec![g_bal_3],
        },
    )
    .unwrap();
    apply_pqc_refund(
        Some(&policy),
        &mut pqc,
        guarantee_2,
        g_bal_3_comm.0,
        &refund_proof,
    )
    .unwrap();
    assert_eq!(pqc.account_sequence(&guarantor_acct), 3);
    assert!(pqc.funded_guarantees[&id_key(&guarantee_2)].refunded);
    pqc.validate().unwrap();
}
