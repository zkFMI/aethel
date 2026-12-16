use super::*;

/// The key an obligor signs payments with, in either of two suites: an
/// Ed25519 key by default, or (feature `hybrid`) a zkfmi-crypto hybrid
/// record bound to the obligor's participant id.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PaymentKey {
    Ed25519 {
        public_key: [u8; 32],
        key_id: String,
        key_version: u32,
        not_before: u64,
        not_after: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revoked_at: Option<u64>,
    },
    #[cfg(feature = "hybrid")]
    Hybrid(KeyRecord),
}

impl PaymentKey {
    pub fn key_id(&self) -> &str {
        match self {
            Self::Ed25519 { key_id, .. } => key_id,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.key_id.as_str(),
        }
    }

    pub fn key_version(&self) -> u32 {
        match self {
            Self::Ed25519 { key_version, .. } => *key_version,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.key_version,
        }
    }

    /// The full public key the suite verifies with.
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Ed25519 { public_key, .. } => public_key.to_vec(),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.public_key.clone(),
        }
    }

    /// Ends the key: nothing signed under it is accepted from `at` on.
    pub fn revoke(&mut self, at: u64) {
        match self {
            Self::Ed25519 { revoked_at, .. } => *revoked_at = Some(at),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.revoked_at = Some(at),
        }
    }

    /// Well formed and the obligor's: a hybrid record must carry the
    /// obligor's commitment as its participant id and the settlement purpose.
    pub(super) fn validate(&self, obligor_commitment: &Commitment) -> Result<(), WalletError> {
        match self {
            Self::Ed25519 {
                public_key,
                key_id,
                key_version,
                not_before,
                not_after,
                revoked_at,
            } => {
                let _ = obligor_commitment;
                if !is_verifying_key(public_key)
                    || key_id.is_empty()
                    || key_id.len() > 128
                    || key_id.chars().any(char::is_control)
                    || *key_version == 0
                    || !valid_window(*not_before, *not_after)
                    || revoked_at.is_some_and(|at| at == 0 || at > MAX_UNIX_TIME)
                {
                    return Err(WalletError::InvalidAuthorization);
                }
                Ok(())
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => {
                record
                    .validate()
                    .map_err(|_| WalletError::InvalidAuthorization)?;
                if record.suite != PAYMENT_SUITE
                    || record.purpose != KeyPurpose::SettlementInstruction
                    || record.participant_id.as_str() != id_key(obligor_commitment)
                {
                    return Err(WalletError::InvalidAuthorization);
                }
                Ok(())
            }
        }
    }

    pub(super) fn valid_at(&self, now: u64) -> Result<(), WalletError> {
        match self {
            Self::Ed25519 {
                not_before,
                not_after,
                revoked_at,
                ..
            } => {
                if now < *not_before || now > *not_after || revoked_at.is_some_and(|at| now >= at) {
                    return Err(WalletError::OutsideValidityWindow);
                }
                Ok(())
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record
                .valid_at(now)
                .map_err(|_| WalletError::OutsideValidityWindow),
        }
    }

    pub(super) fn verify(
        &self,
        statement: &Commitment,
        signature: &[u8],
    ) -> Result<(), WalletError> {
        match self {
            Self::Ed25519 { public_key, .. } => {
                verify_key_signature(public_key, statement, signature)
                    .map_err(|_| WalletError::InvalidSignature)
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => HybridVerifier
                .verify(
                    KeyPurpose::SettlementInstruction,
                    &record.public_key,
                    statement,
                    signature,
                )
                .map_err(|_| WalletError::InvalidSignature),
        }
    }
}

/// A handle that signs payments under one [`PaymentKey`].
pub trait PaymentSigner {
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, statement: &Commitment) -> Result<Vec<u8>, WalletError>;
}

impl PaymentSigner for ed25519_dalek::SigningKey {
    fn public_key(&self) -> Vec<u8> {
        self.verifying_key().to_bytes().to_vec()
    }

    fn sign(&self, statement: &Commitment) -> Result<Vec<u8>, WalletError> {
        Ok(ed25519_dalek::Signer::sign(self, statement)
            .to_bytes()
            .to_vec())
    }
}

#[cfg(feature = "hybrid")]
impl PaymentSigner for zkfmi_crypto::hybrid::signature::HybridSigner {
    fn public_key(&self) -> Vec<u8> {
        zkfmi_crypto::traits::Signer::public_key(self)
    }

    fn sign(&self, statement: &Commitment) -> Result<Vec<u8>, WalletError> {
        if zkfmi_crypto::traits::Signer::suite(self) != PAYMENT_SUITE {
            return Err(WalletError::InvalidSignature);
        }
        zkfmi_crypto::traits::Signer::sign(self, KeyPurpose::SettlementInstruction, statement)
            .map_err(|_| WalletError::InvalidSignature)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Installment {
    pub sequence: u64,
    pub due_at: u64,
    pub units: u64,
}

/// The schedule the obligor owes on one stream, in settlement-asset units.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentSchedule {
    pub stream_id: Identifier,
    pub obligor_commitment: Commitment,
    pub payee_commitment: Commitment,
    pub settlement_asset_id: Identifier,
    pub installments: Vec<Installment>,
}

impl PaymentSchedule {
    pub fn validate(&self) -> Result<(), WalletError> {
        if [
            self.stream_id,
            self.obligor_commitment,
            self.payee_commitment,
            self.settlement_asset_id,
        ]
        .contains(&ZERO)
            || self.obligor_commitment == self.payee_commitment
            || self.installments.is_empty()
        {
            return Err(WalletError::InvalidSchedule);
        }
        let mut previous: Option<&Installment> = None;
        for installment in &self.installments {
            let expected_sequence = previous.map_or(1, |last| last.sequence + 1);
            if installment.sequence != expected_sequence
                || installment.units == 0
                || !valid_time(installment.due_at)
                || previous.is_some_and(|last| last.due_at >= installment.due_at)
            {
                return Err(WalletError::InvalidSchedule);
            }
            previous = Some(installment);
        }
        Ok(())
    }

    pub fn installment(&self, sequence: u64) -> Option<&Installment> {
        self.installments
            .iter()
            .find(|installment| installment.sequence == sequence)
    }

    /// Installments due in `[from, until]`.
    pub fn projection(&self, from: u64, until: u64) -> Vec<Installment> {
        self.installments
            .iter()
            .filter(|installment| from <= installment.due_at && installment.due_at <= until)
            .copied()
            .collect()
    }

    pub fn total_units(&self) -> Result<u64, WalletError> {
        self.installments
            .iter()
            .try_fold(0u64, |total, installment| {
                total.checked_add(installment.units)
            })
            .ok_or(WalletError::ArithmeticOverflow)
    }
}

/// A standing, bounded permission to sign payments to one payee. Nothing can
/// be signed above the per-payment ceiling or above the period ceiling
/// counted over all payments enqueued in one period.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreAuthorization {
    pub authorization_id: Identifier,
    pub stream_id: Identifier,
    pub obligor_commitment: Commitment,
    pub payee_commitment: Commitment,
    pub settlement_asset_id: Identifier,
    pub payment_key: PaymentKey,
    pub per_payment_ceiling: u64,
    pub period_ceiling: u64,
    pub period_seconds: u64,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl PreAuthorization {
    pub fn validate(&self) -> Result<(), WalletError> {
        if [
            self.authorization_id,
            self.stream_id,
            self.obligor_commitment,
            self.payee_commitment,
            self.settlement_asset_id,
        ]
        .contains(&ZERO)
            || self.per_payment_ceiling == 0
            || self.period_ceiling < self.per_payment_ceiling
            || self.period_seconds == 0
            || !valid_window(self.valid_from, self.valid_until)
        {
            return Err(WalletError::InvalidAuthorization);
        }
        self.payment_key.validate(&self.obligor_commitment)
    }

    pub(super) fn permits(&self, payment: &PaymentRequest, now: u64) -> Result<(), WalletError> {
        if payment.authorization_id != self.authorization_id
            || payment.stream_id != self.stream_id
            || payment.obligor_commitment != self.obligor_commitment
            || payment.payee_commitment != self.payee_commitment
            || payment.settlement_asset_id != self.settlement_asset_id
        {
            return Err(WalletError::AuthorizationMismatch);
        }
        if now < self.valid_from || now > self.valid_until {
            return Err(WalletError::OutsideValidityWindow);
        }
        self.payment_key.valid_at(now)?;
        if payment.units > self.per_payment_ceiling {
            return Err(WalletError::ExceedsAuthorization);
        }
        Ok(())
    }

    pub(super) fn period_index(&self, at: u64) -> u64 {
        at.saturating_sub(self.valid_from) / self.period_seconds
    }
}

/// One payment the obligor is asked to sign.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PaymentRequest {
    pub payment_id: Identifier,
    pub stream_id: Identifier,
    pub installment_sequence: u64,
    pub units: u64,
    pub obligor_commitment: Commitment,
    pub payee_commitment: Commitment,
    pub settlement_asset_id: Identifier,
    pub due_at: u64,
    pub authorization_id: Identifier,
}

impl PaymentRequest {
    pub fn statement(&self) -> Result<Commitment, WalletError> {
        if [
            self.payment_id,
            self.stream_id,
            self.obligor_commitment,
            self.payee_commitment,
            self.settlement_asset_id,
            self.authorization_id,
        ]
        .contains(&ZERO)
            || self.installment_sequence == 0
            || self.units == 0
            || !valid_time(self.due_at)
        {
            return Err(WalletError::InvalidPayment);
        }
        Ok(digest(PAYMENT_DOMAIN, self)?)
    }
}

/// Handed to the obligor's signer. The signer signs `statement`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SigningRequest {
    pub payment: PaymentRequest,
    pub statement: Commitment,
    pub created_at: u64,
    pub payment_key: PaymentKey,
}

impl SigningRequest {
    /// Signs the request with the obligor's key. Kept here so a caller with
    /// the key in hand produces exactly the form [`ObligationWallet::enqueue`]
    /// verifies; a remote signer returns the same structure.
    pub fn sign(self, signer: &dyn PaymentSigner) -> Result<SignedPayment, WalletError> {
        if self.payment.statement()? != self.statement
            || signer.public_key() != self.payment_key.public_key()
            || self.payment_key.valid_at(self.created_at).is_err()
        {
            return Err(WalletError::InvalidSignature);
        }
        Ok(SignedPayment {
            payment: self.payment,
            key_id: self.payment_key.key_id().to_owned(),
            key_version: self.payment_key.key_version(),
            signature: signer.sign(&self.statement)?,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedPayment {
    pub payment: PaymentRequest,
    pub key_id: String,
    pub key_version: u32,
    pub signature: Vec<u8>,
}

impl SignedPayment {
    pub fn verify(
        &self,
        authorization: &PreAuthorization,
        now: u64,
    ) -> Result<Commitment, WalletError> {
        let statement = self.payment.statement()?;
        authorization.validate()?;
        authorization.permits(&self.payment, now)?;
        if self.key_id != authorization.payment_key.key_id()
            || self.key_version != authorization.payment_key.key_version()
        {
            return Err(WalletError::InvalidSignature);
        }
        authorization
            .payment_key
            .verify(&statement, &self.signature)?;
        Ok(statement)
    }
}

/// Exponential backoff with a ceiling on both the delay and the attempts.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_seconds: u64,
    pub max_delay_seconds: u64,
}

impl RetryPolicy {
    pub fn validate(&self) -> Result<(), WalletError> {
        if self.max_attempts == 0
            || self.base_delay_seconds == 0
            || self.max_delay_seconds < self.base_delay_seconds
        {
            return Err(WalletError::InvalidRetryPolicy);
        }
        Ok(())
    }

    /// Delay before attempt number `attempts + 1`.
    pub fn delay_after(&self, attempts: u32) -> u64 {
        let shift = attempts.saturating_sub(1).min(63);
        self.base_delay_seconds
            .checked_shl(shift)
            .unwrap_or(self.max_delay_seconds)
            .min(self.max_delay_seconds)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum QueueStatus {
    Pending,
    InFlight {
        attempt: u32,
        submitted_at: u64,
    },
    RetryScheduled {
        attempts: u32,
        next_attempt_at: u64,
        last_failure_digest: Commitment,
    },
    Acknowledged {
        receipt_digest: Commitment,
        settled_units: u64,
        finalized_at: u64,
    },
    Abandoned {
        attempts: u32,
        last_failure_digest: Commitment,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueueEntry {
    pub payment: SignedPayment,
    pub statement: Commitment,
    pub status: QueueStatus,
    pub enqueued_at: u64,
}

impl QueueEntry {
    pub(super) fn is_live(&self) -> bool {
        !matches!(self.status, QueueStatus::Abandoned { .. })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EnqueueOutcome {
    Accepted,
    /// The same payment was already queued; nothing changed.
    Duplicate,
}

/// What the authoritative side reports for one payment.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SettlementReceipt {
    pub payment_id: Identifier,
    pub receipt_digest: Commitment,
    pub settled_units: u64,
    pub finalized_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconciliation {
    Matched,
    /// The same receipt was already applied; nothing changed.
    AlreadyReconciled,
    /// The authoritative side settled a different amount. The wallet records
    /// nothing: the discrepancy is for the obligor to resolve upstream.
    UnitsMismatch {
        expected: u64,
        settled: u64,
    },
    UnknownPayment,
}

/// Failure from the verified receipt entrypoint. `reconcile` remains the
/// local projection update; callers receiving external receipts should use
/// `reconcile_verified_with` so the source check runs before state changes.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifiedReconcileError {
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error("settlement receipt verification failed: {0}")]
    Verification(String),
}
