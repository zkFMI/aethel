
use super::*;
use ed25519_dalek::SigningKey;

fn id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn schedule() -> PaymentSchedule {
    PaymentSchedule {
        stream_id: id(20),
        obligor_commitment: id(21),
        payee_commitment: id(22),
        settlement_asset_id: id(23),
        installments: vec![
            Installment {
                sequence: 1,
                due_at: 100,
                units: 40,
            },
            Installment {
                sequence: 2,
                due_at: 200,
                units: 40,
            },
            Installment {
                sequence: 3,
                due_at: 300,
                units: 40,
            },
        ],
    }
}

fn payment_key(not_before: u64, not_after: u64, revoked_at: Option<u64>) -> PaymentKey {
    PaymentKey::Ed25519 {
        public_key: payment_signer().verifying_key().to_bytes(),
        key_id: "aethel-obligor-payment-test-v1".into(),
        key_version: 1,
        not_before,
        not_after,
        revoked_at,
    }
}

fn authorization() -> PreAuthorization {
    PreAuthorization {
        authorization_id: id(30),
        stream_id: id(20),
        obligor_commitment: id(21),
        payee_commitment: id(22),
        settlement_asset_id: id(23),
        payment_key: payment_key(1, 20_000, None),
        per_payment_ceiling: 40,
        period_ceiling: 80,
        period_seconds: 1_000,
        valid_from: 1,
        valid_until: 10_000,
    }
}

fn payment_signer() -> SigningKey {
    SigningKey::from_bytes(&id(7))
}

fn attacker_signer() -> SigningKey {
    SigningKey::from_bytes(&id(9))
}

fn wallet() -> ObligationWallet {
    let mut wallet = ObligationWallet::new(
        schedule(),
        RetryPolicy {
            max_attempts: 3,
            base_delay_seconds: 10,
            max_delay_seconds: 15,
        },
    )
    .unwrap();
    wallet.add_authorization(authorization(), 1).unwrap();
    wallet
}

fn signed(wallet: &ObligationWallet, sequence: u64, payment: u8, now: u64) -> SignedPayment {
    wallet
        .prepare(sequence, &id(30), id(payment), now)
        .unwrap()
        .sign(&payment_signer())
        .unwrap()
}

#[test]
fn projection_reads_the_schedule() {
    let wallet = wallet();
    assert_eq!(
        wallet
            .schedule
            .projection(150, 300)
            .iter()
            .map(|installment| installment.sequence)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(wallet.schedule.total_units().unwrap(), 120);
    let mut broken = schedule();
    broken.installments[1].due_at = 100;
    assert_eq!(broken.validate(), Err(WalletError::InvalidSchedule));
}

#[test]
fn pre_authorization_bounds_every_payment_and_every_period() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    wallet.enqueue(signed(&wallet, 2, 2, 60), 60).unwrap();
    assert_eq!(
        wallet.prepare(3, &id(30), id(3), 70),
        Err(WalletError::ExceedsAuthorization)
    );
    // The next period opens the budget again.
    assert!(wallet.prepare(3, &id(30), id(3), 1_100).is_ok());
    let mut small = authorization();
    small.authorization_id = id(31);
    small.per_payment_ceiling = 39;
    small.period_ceiling = 39;
    wallet.add_authorization(small, 1).unwrap();
    assert_eq!(
        wallet.prepare(3, &id(31), id(3), 70),
        Err(WalletError::ExceedsAuthorization)
    );
    assert_eq!(
        wallet.prepare(3, &id(30), id(3), 10_001),
        Err(WalletError::OutsideValidityWindow)
    );
}

#[test]
fn duplicate_delivery_is_idempotent_and_a_forged_payment_is_refused() {
    let mut wallet = wallet();
    let payment = signed(&wallet, 1, 1, 50);
    assert_eq!(
        wallet.enqueue(payment.clone(), 50),
        Ok(EnqueueOutcome::Accepted)
    );
    assert_eq!(
        wallet.enqueue(payment.clone(), 51),
        Ok(EnqueueOutcome::Duplicate)
    );
    assert_eq!(wallet.queue.len(), 1);
    let mut forged = payment.clone();
    forged.payment.units = 1;
    assert_eq!(wallet.enqueue(forged, 52), Err(WalletError::Replay));
    let mut different = wallet
        .prepare(2, &id(30), id(1), 52)
        .unwrap()
        .sign(&payment_signer())
        .unwrap();
    different.payment.payment_id = id(1);
    assert_eq!(wallet.enqueue(different, 52), Err(WalletError::Replay));
    assert_eq!(
        wallet.prepare(1, &id(30), id(9), 53),
        Err(WalletError::InstallmentAlreadyQueued)
    );
}

#[test]
fn the_queue_retries_with_backoff_and_then_abandons() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    assert_eq!(wallet.mark_in_flight(&id(1), 60), Ok(1));
    assert!(wallet.next_ready(60).is_none());
    let status = wallet.mark_failed(&id(1), id(99), 60).unwrap();
    assert_eq!(
        status,
        QueueStatus::RetryScheduled {
            attempts: 1,
            next_attempt_at: 70,
            last_failure_digest: id(99),
        }
    );
    assert!(wallet.next_ready(69).is_none());
    assert_eq!(
        wallet.mark_in_flight(&id(1), 69),
        Err(WalletError::NotReady)
    );
    assert_eq!(wallet.mark_in_flight(&id(1), 70), Ok(2));
    wallet.mark_failed(&id(1), id(99), 70).unwrap();
    assert_eq!(wallet.mark_in_flight(&id(1), 85), Ok(3));
    assert_eq!(
        wallet.mark_failed(&id(1), id(99), 85).unwrap(),
        QueueStatus::Abandoned {
            attempts: 3,
            last_failure_digest: id(99),
        }
    );
    // An abandoned payment frees the installment for a fresh payment.
    assert!(wallet.prepare(1, &id(30), id(2), 90).is_ok());
}

#[test]
fn reconciliation_reports_only_what_the_receipt_says() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    wallet.mark_in_flight(&id(1), 60).unwrap();
    assert_eq!(wallet.settled_units().unwrap(), 0);
    let receipt = SettlementReceipt {
        payment_id: id(1),
        receipt_digest: id(80),
        settled_units: 40,
        finalized_at: 65,
    };
    let mut short = receipt.clone();
    short.settled_units = 30;
    assert_eq!(
        wallet.reconcile(short),
        Ok(Reconciliation::UnitsMismatch {
            expected: 40,
            settled: 30
        })
    );
    assert_eq!(wallet.settled_units().unwrap(), 0);
    assert_eq!(
        wallet.reconcile(receipt.clone()),
        Ok(Reconciliation::Matched)
    );
    assert_eq!(
        wallet.reconcile(receipt.clone()),
        Ok(Reconciliation::AlreadyReconciled)
    );
    assert_eq!(wallet.settled_units().unwrap(), 40);
    let mut other = receipt;
    other.payment_id = id(5);
    other.receipt_digest = id(81);
    assert_eq!(wallet.reconcile(other), Ok(Reconciliation::UnknownPayment));
    assert_eq!(
        wallet
            .unsettled_due(250)
            .iter()
            .map(|installment| installment.sequence)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn one_authoritative_receipt_cannot_be_allocated_to_two_payments() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    wallet.enqueue(signed(&wallet, 2, 5, 50), 50).unwrap();
    let receipt = SettlementReceipt {
        payment_id: id(1),
        receipt_digest: id(80),
        settled_units: 40,
        finalized_at: 65,
    };
    assert_eq!(
        wallet.reconcile(receipt.clone()),
        Ok(Reconciliation::Matched)
    );
    let reused = SettlementReceipt {
        payment_id: id(5),
        ..receipt
    };
    assert_eq!(wallet.reconcile(reused), Err(WalletError::Replay));
    assert_eq!(wallet.settled_units().unwrap(), 40);
}

#[test]
fn verified_receipt_entrypoint_checks_before_mutating_the_wallet() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    let before = wallet.clone();
    let result = wallet.reconcile_verified_with(&id(1), |_payment| {
        Ok(SettlementReceipt {
            payment_id: id(1),
            receipt_digest: id(80),
            settled_units: 40,
            finalized_at: 65,
        })
    });
    assert_eq!(result, Ok(Reconciliation::Matched));
    assert_eq!(wallet.settled_units().unwrap(), 40);

    let mut wallet = before;
    let result =
        wallet.reconcile_verified_with(&id(1), |_payment| Err("unaccepted DeFMI operation".into()));
    assert_eq!(
        result,
        Err(VerifiedReconcileError::Verification(
            "unaccepted DeFMI operation".into()
        ))
    );
    assert_eq!(wallet.receipts.len(), 0);
    assert_eq!(wallet.settled_units().unwrap(), 0);
}

#[test]
fn the_queue_survives_a_snapshot() {
    let mut wallet = wallet();
    wallet.enqueue(signed(&wallet, 1, 1, 50), 50).unwrap();
    wallet.mark_in_flight(&id(1), 60).unwrap();
    wallet.mark_failed(&id(1), id(99), 60).unwrap();
    let snapshot = wallet.snapshot().unwrap();
    let restored = ObligationWallet::restore(&snapshot).unwrap();
    assert_eq!(restored, wallet);
    assert_eq!(restored.root().unwrap(), wallet.root().unwrap());
    assert_eq!(
        restored
            .next_ready(70)
            .map(|entry| entry.payment.payment.payment_id),
        Some(id(1))
    );
    let mut tampered: ObligationWallet = serde_json::from_str(&snapshot).unwrap();
    tampered
        .queue
        .values_mut()
        .next()
        .unwrap()
        .payment
        .payment
        .units = 1;
    let tampered = serde_json::to_string(&tampered).unwrap();
    assert!(ObligationWallet::restore(&tampered).is_err());
}

#[test]
fn authorization_pins_a_key_to_the_schedule_obligor_and_its_window() {
    let retry = RetryPolicy {
        max_attempts: 3,
        base_delay_seconds: 10,
        max_delay_seconds: 15,
    };
    let new_wallet = || ObligationWallet::new(schedule(), retry).unwrap();

    let mut wrong_obligor = authorization();
    wrong_obligor.obligor_commitment = id(44);
    assert_eq!(
        new_wallet().add_authorization(wrong_obligor, 1),
        Err(WalletError::AuthorizationMismatch)
    );

    let mut unversioned = authorization();
    unversioned.payment_key = PaymentKey::Ed25519 {
        public_key: payment_signer().verifying_key().to_bytes(),
        key_id: "aethel-obligor-payment-test-v1".into(),
        key_version: 0,
        not_before: 1,
        not_after: 20_000,
        revoked_at: None,
    };
    assert_eq!(
        new_wallet().add_authorization(unversioned, 1),
        Err(WalletError::InvalidAuthorization)
    );

    let mut unnamed = authorization();
    unnamed.payment_key = PaymentKey::Ed25519 {
        public_key: payment_signer().verifying_key().to_bytes(),
        key_id: String::new(),
        key_version: 1,
        not_before: 1,
        not_after: 20_000,
        revoked_at: None,
    };
    assert_eq!(
        new_wallet().add_authorization(unnamed, 1),
        Err(WalletError::InvalidAuthorization)
    );

    let mut not_yet_valid = authorization();
    not_yet_valid.payment_key = payment_key(2, 20_000, None);
    assert_eq!(
        new_wallet().add_authorization(not_yet_valid, 1),
        Err(WalletError::OutsideValidityWindow)
    );
    let mut expired = authorization();
    expired.payment_key = payment_key(1, 1, None);
    assert_eq!(
        new_wallet().add_authorization(expired, 2),
        Err(WalletError::OutsideValidityWindow)
    );
    let mut revoked = authorization();
    revoked.payment_key = payment_key(1, 20_000, Some(1));
    assert_eq!(
        new_wallet().add_authorization(revoked, 1),
        Err(WalletError::OutsideValidityWindow)
    );

    let mut unavailable = wallet();
    unavailable
        .authorizations
        .get_mut(&id_key(&id(30)))
        .unwrap()
        .payment_key
        .revoke(50);
    assert_eq!(
        unavailable.prepare(1, &id(30), id(1), 50),
        Err(WalletError::OutsideValidityWindow)
    );
}

#[test]
fn only_the_registered_key_and_an_intact_signature_are_accepted() {
    let mut wallet = wallet();
    let request = wallet.prepare(1, &id(30), id(1), 50).unwrap();
    assert_eq!(
        request.clone().sign(&attacker_signer()),
        Err(WalletError::InvalidSignature)
    );
    let authorization = wallet.authorizations.get(&id_key(&id(30))).unwrap().clone();
    let forged = SignedPayment {
        payment: request.payment.clone(),
        key_id: authorization.payment_key.key_id().to_owned(),
        key_version: authorization.payment_key.key_version(),
        signature: PaymentSigner::sign(&attacker_signer(), &request.statement).unwrap(),
    };
    assert_eq!(
        wallet.enqueue(forged, 50),
        Err(WalletError::InvalidSignature)
    );

    let signed = request.sign(&payment_signer()).unwrap();
    assert_eq!(signed.signature.len(), 64);
    for at in [0, 63] {
        let mut altered = signed.clone();
        altered.signature[at] ^= 1;
        assert_eq!(
            altered.verify(&authorization, 50),
            Err(WalletError::InvalidSignature)
        );
    }
    let mut truncated = signed.clone();
    truncated.signature.pop();
    assert_eq!(
        truncated.verify(&authorization, 50),
        Err(WalletError::InvalidSignature)
    );
    let mut trailing = signed.clone();
    trailing.signature.push(0);
    assert_eq!(
        trailing.verify(&authorization, 50),
        Err(WalletError::InvalidSignature)
    );
    let mut wrong_id = signed.clone();
    wrong_id.key_id = "another-key".into();
    assert_eq!(
        wrong_id.verify(&authorization, 50),
        Err(WalletError::InvalidSignature)
    );
    let mut wrong_version = signed;
    wrong_version.key_version += 1;
    assert_eq!(
        wrong_version.verify(&authorization, 50),
        Err(WalletError::InvalidSignature)
    );
}

#[test]
fn retry_and_restore_reuse_the_exact_randomized_signed_wire() {
    let mut authorization = authorization();
    authorization.payment_key = payment_key(1, 51, None);
    let mut wallet = ObligationWallet::new(
        schedule(),
        RetryPolicy {
            max_attempts: 3,
            base_delay_seconds: 10,
            max_delay_seconds: 15,
        },
    )
    .unwrap();
    wallet.add_authorization(authorization, 1).unwrap();
    let request = wallet.prepare(1, &id(30), id(1), 50).unwrap();
    let first = request.clone().sign(&payment_signer()).unwrap();
    // Whatever the suite produces on a second signing (Ed25519 repeats
    // the bytes, a hybrid suite randomizes them), the queue keeps and
    // resends the wire it accepted first.
    let first_wire = serde_json::to_vec(&first).unwrap();
    assert_eq!(
        wallet.enqueue(first.clone(), 50),
        Ok(EnqueueOutcome::Accepted)
    );
    assert_eq!(
        wallet.enqueue(first.clone(), 500),
        Ok(EnqueueOutcome::Duplicate)
    );
    // The same payment id with any other wire is a replay, refused before
    // the signature is even looked at.
    let mut replay = first.clone();
    replay.signature.push(0);
    assert_eq!(wallet.enqueue(replay, 500), Err(WalletError::Replay));

    let snapshot = wallet.snapshot().unwrap();
    let mut restored = ObligationWallet::restore(&snapshot).unwrap();
    assert_eq!(restored.entry(&id(1)).unwrap().payment, first);
    assert_eq!(
        serde_json::to_vec(&restored.entry(&id(1)).unwrap().payment).unwrap(),
        first_wire
    );
    assert_eq!(
        restored.enqueue(first, 1_000),
        Ok(EnqueueOutcome::Duplicate)
    );
}

#[test]
fn legacy_self_signed_wire_and_invalid_historical_key_are_rejected() {
    let wallet = wallet();
    let signed = signed(&wallet, 1, 1, 50);
    let mut legacy = serde_json::to_value(&signed).unwrap();
    let fields = legacy.as_object_mut().unwrap();
    fields.remove("keyId");
    fields.remove("keyVersion");
    fields.insert(
        "signerPublicKey".into(),
        serde_json::to_value([7_u8; 32]).unwrap(),
    );
    assert!(serde_json::from_value::<SignedPayment>(legacy).is_err());

    let mut accepted = wallet;
    accepted.enqueue(signed, 50).unwrap();
    let mut invalid_history = accepted.clone();
    invalid_history
        .authorizations
        .get_mut(&id_key(&id(30)))
        .unwrap()
        .payment_key
        .revoke(50);
    assert!(ObligationWallet::restore(&serde_json::to_string(&invalid_history).unwrap()).is_err());

    let mut legacy_snapshot = serde_json::to_value(accepted).unwrap();
    let authorization_key = id_key(&id(30));
    let stored = legacy_snapshot["authorizations"]
        .get_mut(&authorization_key)
        .unwrap()
        .as_object_mut()
        .unwrap();
    stored.remove("obligorCommitment");
    stored.remove("paymentKey");
    assert!(ObligationWallet::restore(&serde_json::to_string(&legacy_snapshot).unwrap()).is_err());
}
