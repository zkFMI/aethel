use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObligationWallet {
    pub schedule: PaymentSchedule,
    pub retry: RetryPolicy,
    pub authorizations: BTreeMap<String, PreAuthorization>,
    pub queue: BTreeMap<String, QueueEntry>,
    pub receipts: BTreeMap<String, SettlementReceipt>,
}

impl ObligationWallet {
    pub fn new(schedule: PaymentSchedule, retry: RetryPolicy) -> Result<Self, WalletError> {
        schedule.validate()?;
        retry.validate()?;
        Ok(Self {
            schedule,
            retry,
            authorizations: BTreeMap::new(),
            queue: BTreeMap::new(),
            receipts: BTreeMap::new(),
        })
    }

    /// Digest of the whole durable state.
    pub fn root(&self) -> Result<Commitment, WalletError> {
        self.validate()?;
        Ok(digest(WALLET_DOMAIN, self)?)
    }

    /// Rebuilds a wallet from its serialized form, refusing an inconsistent one.
    pub fn restore(snapshot: &str) -> Result<Self, WalletError> {
        let wallet: Self = serde_json::from_str(snapshot).map_err(|_| WalletError::InvalidState)?;
        wallet.validate()?;
        Ok(wallet)
    }

    pub fn snapshot(&self) -> Result<String, WalletError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|_| WalletError::Encoding)
    }

    pub fn add_authorization(
        &mut self,
        authorization: PreAuthorization,
        now: u64,
    ) -> Result<(), WalletError> {
        authorization.validate()?;
        if authorization.stream_id != self.schedule.stream_id
            || authorization.obligor_commitment != self.schedule.obligor_commitment
            || authorization.payee_commitment != self.schedule.payee_commitment
            || authorization.settlement_asset_id != self.schedule.settlement_asset_id
        {
            return Err(WalletError::AuthorizationMismatch);
        }
        authorization.payment_key.valid_at(now)?;
        let key = id_key(&authorization.authorization_id);
        if self.authorizations.contains_key(&key) {
            return Err(WalletError::Replay);
        }
        self.authorizations.insert(key, authorization);
        Ok(())
    }

    pub fn entry(&self, payment_id: &Identifier) -> Result<&QueueEntry, WalletError> {
        self.queue
            .get(&id_key(payment_id))
            .ok_or(WalletError::UnknownPayment)
    }

    /// Prepares the payment of one installment under one authorization. The
    /// bounds are checked here so the signer is never asked to sign a payment
    /// the wallet would refuse to queue.
    pub fn prepare(
        &self,
        installment_sequence: u64,
        authorization_id: &Identifier,
        payment_id: Identifier,
        now: u64,
    ) -> Result<SigningRequest, WalletError> {
        let installment = self
            .schedule
            .installment(installment_sequence)
            .ok_or(WalletError::UnknownInstallment)?;
        let payment = PaymentRequest {
            payment_id,
            stream_id: self.schedule.stream_id,
            installment_sequence,
            units: installment.units,
            obligor_commitment: self.schedule.obligor_commitment,
            payee_commitment: self.schedule.payee_commitment,
            settlement_asset_id: self.schedule.settlement_asset_id,
            due_at: installment.due_at,
            authorization_id: *authorization_id,
        };
        let statement = payment.statement()?;
        self.check_bounds(&payment, now)?;
        let authorization = self
            .authorizations
            .get(&id_key(authorization_id))
            .ok_or(WalletError::UnknownAuthorization)?;
        Ok(SigningRequest {
            payment,
            statement,
            created_at: now,
            payment_key: authorization.payment_key.clone(),
        })
    }

    /// Queues a signed payment. Idempotent on `payment_id`: the same payment
    /// delivered twice is accepted once and reported as a duplicate after.
    pub fn enqueue(
        &mut self,
        signed: SignedPayment,
        now: u64,
    ) -> Result<EnqueueOutcome, WalletError> {
        let statement = signed.payment.statement()?;
        let key = id_key(&signed.payment.payment_id);
        if let Some(existing) = self.queue.get(&key) {
            return if existing.statement == statement && existing.payment == signed {
                Ok(EnqueueOutcome::Duplicate)
            } else {
                Err(WalletError::Replay)
            };
        }
        let authorization = self
            .authorizations
            .get(&id_key(&signed.payment.authorization_id))
            .ok_or(WalletError::UnknownAuthorization)?;
        signed.verify(authorization, now)?;
        let installment = self
            .schedule
            .installment(signed.payment.installment_sequence)
            .ok_or(WalletError::UnknownInstallment)?;
        if signed.payment.stream_id != self.schedule.stream_id
            || signed.payment.units != installment.units
            || signed.payment.due_at != installment.due_at
            || signed.payment.obligor_commitment != self.schedule.obligor_commitment
            || signed.payment.payee_commitment != self.schedule.payee_commitment
            || signed.payment.settlement_asset_id != self.schedule.settlement_asset_id
        {
            return Err(WalletError::ScheduleMismatch);
        }
        self.check_bounds(&signed.payment, now)?;
        self.queue.insert(
            key,
            QueueEntry {
                payment: signed,
                statement,
                status: QueueStatus::Pending,
                enqueued_at: now,
            },
        );
        Ok(EnqueueOutcome::Accepted)
    }

    /// The next payment to deliver: pending, or scheduled for a retry that is
    /// due, earliest installment first.
    pub fn next_ready(&self, now: u64) -> Option<&QueueEntry> {
        self.queue
            .values()
            .filter(|entry| match &entry.status {
                QueueStatus::Pending => true,
                QueueStatus::RetryScheduled {
                    next_attempt_at, ..
                } => *next_attempt_at <= now,
                _ => false,
            })
            .min_by_key(|entry| {
                (
                    entry.payment.payment.due_at,
                    entry.payment.payment.installment_sequence,
                )
            })
    }

    pub fn mark_in_flight(
        &mut self,
        payment_id: &Identifier,
        now: u64,
    ) -> Result<u32, WalletError> {
        let entry = self
            .queue
            .get_mut(&id_key(payment_id))
            .ok_or(WalletError::UnknownPayment)?;
        let attempt = match &entry.status {
            QueueStatus::Pending => 1,
            QueueStatus::RetryScheduled {
                attempts,
                next_attempt_at,
                ..
            } => {
                if *next_attempt_at > now {
                    return Err(WalletError::NotReady);
                }
                attempts + 1
            }
            _ => return Err(WalletError::NotReady),
        };
        entry.status = QueueStatus::InFlight {
            attempt,
            submitted_at: now,
        };
        Ok(attempt)
    }

    /// Records a delivery failure and schedules the retry, or abandons the
    /// payment once the policy's attempts are exhausted.
    pub fn mark_failed(
        &mut self,
        payment_id: &Identifier,
        failure_digest: Commitment,
        now: u64,
    ) -> Result<QueueStatus, WalletError> {
        if failure_digest == ZERO {
            return Err(WalletError::InvalidPayment);
        }
        let retry = self.retry;
        let entry = self
            .queue
            .get_mut(&id_key(payment_id))
            .ok_or(WalletError::UnknownPayment)?;
        let QueueStatus::InFlight { attempt, .. } = entry.status else {
            return Err(WalletError::NotReady);
        };
        entry.status = if attempt >= retry.max_attempts {
            QueueStatus::Abandoned {
                attempts: attempt,
                last_failure_digest: failure_digest,
            }
        } else {
            QueueStatus::RetryScheduled {
                attempts: attempt,
                next_attempt_at: now.saturating_add(retry.delay_after(attempt)),
                last_failure_digest: failure_digest,
            }
        };
        Ok(entry.status.clone())
    }

    /// Reconciles an authoritative receipt against the queue. A receipt for
    /// the queued amount acknowledges the payment; the same receipt again
    /// changes nothing; a different amount is reported and recorded nowhere.
    pub fn reconcile(&mut self, receipt: SettlementReceipt) -> Result<Reconciliation, WalletError> {
        if receipt.receipt_digest == ZERO || !valid_time(receipt.finalized_at) {
            return Err(WalletError::InvalidReceipt);
        }
        let key = id_key(&receipt.payment_id);
        if self.receipts.values().any(|existing| {
            existing.receipt_digest == receipt.receipt_digest
                && existing.payment_id != receipt.payment_id
        }) {
            return Err(WalletError::Replay);
        }
        let Some(entry) = self.queue.get_mut(&key) else {
            return Ok(Reconciliation::UnknownPayment);
        };
        if let QueueStatus::Acknowledged { receipt_digest, .. } = &entry.status {
            return if *receipt_digest == receipt.receipt_digest {
                Ok(Reconciliation::AlreadyReconciled)
            } else {
                Err(WalletError::Replay)
            };
        }
        if !entry.is_live() {
            return Err(WalletError::NotReady);
        }
        let expected = entry.payment.payment.units;
        if receipt.settled_units != expected {
            return Ok(Reconciliation::UnitsMismatch {
                expected,
                settled: receipt.settled_units,
            });
        }
        entry.status = QueueStatus::Acknowledged {
            receipt_digest: receipt.receipt_digest,
            settled_units: receipt.settled_units,
            finalized_at: receipt.finalized_at,
        };
        self.receipts.insert(key, receipt);
        Ok(Reconciliation::Matched)
    }

    /// Verifies a receipt against the queued signed payment before applying it.
    /// The verifier returns only after checking the authoritative settlement
    /// record; the wallet then rechecks the payment signature at settlement
    /// time and applies the receipt through the same idempotent path.
    pub fn reconcile_verified_with<F>(
        &mut self,
        payment_id: &Identifier,
        verify: F,
    ) -> Result<Reconciliation, VerifiedReconcileError>
    where
        F: FnOnce(&SignedPayment) -> Result<SettlementReceipt, String>,
    {
        let key = id_key(payment_id);
        let Some(entry) = self.queue.get(&key) else {
            return Ok(Reconciliation::UnknownPayment);
        };
        let receipt = verify(&entry.payment).map_err(VerifiedReconcileError::Verification)?;
        if receipt.payment_id != *payment_id {
            return Err(VerifiedReconcileError::Verification(
                "verified receipt names another payment".into(),
            ));
        }
        let authorization = self
            .authorizations
            .get(&id_key(&entry.payment.payment.authorization_id))
            .ok_or(WalletError::InvalidState)?;
        entry
            .payment
            .verify(authorization, receipt.finalized_at)
            .map_err(|error| VerifiedReconcileError::Verification(error.to_string()))?;
        if self
            .receipts
            .get(&key)
            .is_some_and(|existing| existing != &receipt)
        {
            return Err(VerifiedReconcileError::Verification(
                "accepted DeFMI receipt differs from the wallet's prior receipt".into(),
            ));
        }
        self.reconcile(receipt)
            .map_err(VerifiedReconcileError::Wallet)
    }

    /// Units the authoritative side has confirmed settled. Derived from
    /// receipts alone.
    pub fn settled_units(&self) -> Result<u64, WalletError> {
        self.receipts
            .values()
            .try_fold(0u64, |total, receipt| {
                total.checked_add(receipt.settled_units)
            })
            .ok_or(WalletError::ArithmeticOverflow)
    }

    /// Installments due by `now` for which no receipt has been reconciled.
    pub fn unsettled_due(&self, now: u64) -> Vec<Installment> {
        self.schedule
            .installments
            .iter()
            .filter(|installment| installment.due_at <= now)
            .filter(|installment| {
                !self.queue.values().any(|entry| {
                    entry.payment.payment.installment_sequence == installment.sequence
                        && matches!(entry.status, QueueStatus::Acknowledged { .. })
                })
            })
            .copied()
            .collect()
    }

    pub fn validate(&self) -> Result<(), WalletError> {
        self.schedule.validate()?;
        self.retry.validate()?;
        for (key, authorization) in &self.authorizations {
            authorization.validate()?;
            if key != &id_key(&authorization.authorization_id)
                || authorization.stream_id != self.schedule.stream_id
                || authorization.obligor_commitment != self.schedule.obligor_commitment
                || authorization.payee_commitment != self.schedule.payee_commitment
                || authorization.settlement_asset_id != self.schedule.settlement_asset_id
            {
                return Err(WalletError::InvalidState);
            }
        }
        for (key, entry) in &self.queue {
            let authorization = self
                .authorizations
                .get(&id_key(&entry.payment.payment.authorization_id))
                .ok_or(WalletError::InvalidState)?;
            let statement = entry
                .payment
                .verify(authorization, entry.enqueued_at)
                .map_err(|_| WalletError::InvalidState)?;
            let installment = self
                .schedule
                .installment(entry.payment.payment.installment_sequence)
                .ok_or(WalletError::InvalidState)?;
            if key != &id_key(&entry.payment.payment.payment_id)
                || statement != entry.statement
                || entry.payment.payment.units != installment.units
                || entry.payment.payment.due_at != installment.due_at
                || entry.payment.payment.stream_id != self.schedule.stream_id
                || entry.payment.payment.obligor_commitment != self.schedule.obligor_commitment
                || entry.payment.payment.payee_commitment != self.schedule.payee_commitment
                || entry.payment.payment.settlement_asset_id != self.schedule.settlement_asset_id
            {
                return Err(WalletError::InvalidState);
            }
            match (&entry.status, self.receipts.get(key)) {
                (
                    QueueStatus::Acknowledged {
                        receipt_digest,
                        settled_units,
                        finalized_at,
                    },
                    Some(receipt),
                ) if receipt.receipt_digest == *receipt_digest
                    && receipt.settled_units == *settled_units
                    && receipt.finalized_at == *finalized_at
                    && *settled_units == entry.payment.payment.units => {}
                (QueueStatus::Acknowledged { .. }, _) | (_, Some(_)) => {
                    return Err(WalletError::InvalidState)
                }
                _ => {}
            }
        }
        if self
            .receipts
            .keys()
            .any(|key| !self.queue.contains_key(key))
        {
            return Err(WalletError::InvalidState);
        }
        Ok(())
    }

    fn check_bounds(&self, payment: &PaymentRequest, now: u64) -> Result<(), WalletError> {
        let authorization = self
            .authorizations
            .get(&id_key(&payment.authorization_id))
            .ok_or(WalletError::UnknownAuthorization)?;
        authorization.permits(payment, now)?;
        let period = authorization.period_index(now);
        let spent = self
            .queue
            .values()
            .filter(|entry| {
                entry.is_live()
                    && entry.payment.payment.authorization_id == payment.authorization_id
                    && authorization.period_index(entry.enqueued_at) == period
            })
            .try_fold(0u64, |total, entry| {
                total.checked_add(entry.payment.payment.units)
            })
            .ok_or(WalletError::ArithmeticOverflow)?;
        if spent
            .checked_add(payment.units)
            .ok_or(WalletError::ArithmeticOverflow)?
            > authorization.period_ceiling
        {
            return Err(WalletError::ExceedsAuthorization);
        }
        if self.queue.values().any(|entry| {
            entry.is_live()
                && entry.payment.payment.installment_sequence == payment.installment_sequence
                && entry.payment.payment.payment_id != payment.payment_id
        }) {
            return Err(WalletError::InstallmentAlreadyQueued);
        }
        Ok(())
    }
}
