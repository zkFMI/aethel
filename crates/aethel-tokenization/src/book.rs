use super::*;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenizationBook {
    pub token_series: BTreeMap<String, TokenSeries>,
    pub authorizations: BTreeMap<String, IssuanceAuthorization>,
    /// Keyed by issuance id.
    pub accounts: BTreeMap<String, SupplyAccount>,
    pub intents: BTreeMap<String, RecordedIntent>,
    pub used_operations: BTreeSet<String>,
}

/// A request to create units against one issuance authorization.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MintRequest {
    pub operation_id: Identifier,
    pub intent_id: Identifier,
    pub issuance_id: Identifier,
    pub units: u64,
    pub recipient_commitment: Commitment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tranche_id: Option<Identifier>,
}

/// A request to destroy units of one issuance.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BurnRequest {
    pub operation_id: Identifier,
    pub intent_id: Identifier,
    pub issuance_id: Identifier,
    pub units: u64,
    pub holder_commitment: Commitment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tranche_id: Option<Identifier>,
    pub reason: BurnReason,
}

impl TokenizationBook {
    pub fn root(&self) -> Result<Commitment, TokenizationError> {
        self.validate()?;
        Ok(digest(TOKENIZATION_BOOK_DOMAIN, self)?)
    }

    pub fn token_series(
        &self,
        token_series_id: &Identifier,
    ) -> Result<&TokenSeries, TokenizationError> {
        self.token_series
            .get(&id_key(token_series_id))
            .ok_or(TokenizationError::UnknownTokenSeries)
    }

    pub fn authorization(
        &self,
        issuance_id: &Identifier,
    ) -> Result<&IssuanceAuthorization, TokenizationError> {
        self.authorizations
            .get(&id_key(issuance_id))
            .ok_or(TokenizationError::UnknownAuthorization)
    }

    pub fn account(&self, issuance_id: &Identifier) -> Result<&SupplyAccount, TokenizationError> {
        self.accounts
            .get(&id_key(issuance_id))
            .ok_or(TokenizationError::UnknownAuthorization)
    }

    pub fn intent(&self, intent_id: &Identifier) -> Result<&RecordedIntent, TokenizationError> {
        self.intents
            .get(&id_key(intent_id))
            .ok_or(TokenizationError::UnknownIntent)
    }

    /// Units of one series that exist on the ledger, summed over issuances.
    pub fn outstanding_units(&self, token_series_id: &Identifier) -> u64 {
        self.authorizations
            .values()
            .filter(|authorization| authorization.token_series_id == *token_series_id)
            .filter_map(|authorization| self.accounts.get(&id_key(&authorization.issuance_id)))
            .map(SupplyAccount::outstanding)
            .sum()
    }

    /// Registers the token definition of `series`, which the caller took from
    /// the authoritative Aethel book.
    pub fn register_token_series(
        &mut self,
        request: RegisterTokenSeries,
        series: &ReceivableSeries,
        now: u64,
    ) -> Result<Commitment, TokenizationError> {
        let statement = request.statement()?;
        request.token_series.bound_to(series)?;
        if now < request.token_series.valid_from || now > request.token_series.maturity {
            return Err(TokenizationError::OutsideValidityWindow);
        }
        let key = id_key(&request.token_series.token_series_id);
        if self.token_series.contains_key(&key)
            || self
                .token_series
                .values()
                .any(|existing| existing.series_id == request.token_series.series_id)
        {
            return Err(TokenizationError::DuplicateTokenSeries);
        }
        self.consume_operation(&request.operation_id)?;
        self.token_series.insert(key, request.token_series);
        Ok(statement)
    }

    /// Opens the unit count of one Aethel issuance. `issuance` is the record
    /// the authoritative Aethel book accepted; the authorization must describe
    /// it exactly and must fit under the series cap.
    pub fn authorize_issuance(
        &mut self,
        authorization: IssuanceAuthorization,
        issuance: &ReceivableIssuance,
        now: u64,
    ) -> Result<Commitment, TokenizationError> {
        let statement = authorization.statement()?;
        authorization.bound_to(issuance)?;
        if !signed_time_has_arrived(authorization.authorized_at, now) {
            return Err(TokenizationError::OutsideValidityWindow);
        }
        let series = self.token_series(&authorization.token_series_id)?;
        if series.series_id != authorization.series_id {
            return Err(TokenizationError::SeriesMismatch);
        }
        if series.status != TokenSeriesStatus::Open || now > series.maturity {
            return Err(TokenizationError::TokenSeriesUnavailable);
        }
        let key = id_key(&authorization.issuance_id);
        if self.authorizations.contains_key(&key)
            || self
                .authorizations
                .values()
                .any(|existing| existing.receivable_reference == authorization.receivable_reference)
        {
            return Err(TokenizationError::DuplicateAuthorization);
        }
        let already_authorized = self
            .authorizations
            .values()
            .filter(|existing| existing.token_series_id == authorization.token_series_id)
            .try_fold(0u64, |total, existing| {
                total.checked_add(existing.authorized_units)
            })
            .ok_or(TokenizationError::ArithmeticOverflow)?;
        if already_authorized
            .checked_add(authorization.authorized_units)
            .ok_or(TokenizationError::ArithmeticOverflow)?
            > series.issuance_cap_units
        {
            return Err(TokenizationError::SupplyExceedsAuthorization);
        }
        self.consume_operation(&authorization.operation_id)?;
        self.accounts.insert(
            key.clone(),
            SupplyAccount {
                authorized_units: authorization.authorized_units,
                ..SupplyAccount::default()
            },
        );
        self.authorizations.insert(key, authorization);
        Ok(statement)
    }

    /// Prepares a mint intent. Pending and applied mints together never
    /// exceed the issuance authorization or the tranche cap.
    pub fn mint(
        &mut self,
        request: MintRequest,
        now: u64,
    ) -> Result<SupplyIntent, TokenizationError> {
        let authorization = self.authorization(&request.issuance_id)?.clone();
        let series = self.token_series(&authorization.token_series_id)?.clone();
        if series.status != TokenSeriesStatus::Open || now > series.maturity {
            return Err(TokenizationError::TokenSeriesUnavailable);
        }
        self.check_tranche(&series, request.tranche_id)?;
        let account = self.account(&request.issuance_id)?;
        if account
            .committed_mint()?
            .checked_add(request.units)
            .ok_or(TokenizationError::ArithmeticOverflow)?
            > account.authorized_units
        {
            return Err(TokenizationError::SupplyExceedsAuthorization);
        }
        if let Some(tranche_id) = request.tranche_id {
            let cap = series
                .tranche(&tranche_id)
                .map(|tranche| tranche.unit_cap)
                .ok_or(TokenizationError::UnknownTranche)?;
            if self
                .tranche_committed_mint(&series.token_series_id, &tranche_id)?
                .checked_add(request.units)
                .ok_or(TokenizationError::ArithmeticOverflow)?
                > cap
            {
                return Err(TokenizationError::SupplyExceedsAuthorization);
            }
        }
        let intent = SupplyIntent {
            intent_id: request.intent_id,
            operation_id: request.operation_id,
            token_series_id: series.token_series_id,
            series_id: series.series_id,
            issuance_id: request.issuance_id,
            receivable_asset_id: series.receivable_asset_id,
            change: SupplyChange::Mint {
                units: request.units,
                recipient_commitment: request.recipient_commitment,
                tranche_id: request.tranche_id,
            },
            authorization_digest: authorization.authorization_digest,
            created_at: now,
        };
        self.record_intent(intent.clone())?;
        let account = self
            .accounts
            .get_mut(&id_key(&request.issuance_id))
            .ok_or(TokenizationError::InvalidState)?;
        account.pending_mint = account
            .pending_mint
            .checked_add(request.units)
            .ok_or(TokenizationError::ArithmeticOverflow)?;
        Ok(intent)
    }

    /// Prepares a burn intent. Units burned never exceed units minted, and the
    /// reason must be one the series' redemption conditions allow.
    pub fn burn(
        &mut self,
        request: BurnRequest,
        now: u64,
    ) -> Result<SupplyIntent, TokenizationError> {
        let authorization = self.authorization(&request.issuance_id)?.clone();
        let series = self.token_series(&authorization.token_series_id)?.clone();
        if series.status == TokenSeriesStatus::Redeemed {
            return Err(TokenizationError::TokenSeriesUnavailable);
        }
        if !series.permits_burn(request.reason) {
            return Err(TokenizationError::RedemptionNotPermitted);
        }
        self.check_tranche(&series, request.tranche_id)?;
        let account = self.account(&request.issuance_id)?;
        let next_pending_burn = account
            .pending_burn
            .checked_add(request.units)
            .ok_or(TokenizationError::ArithmeticOverflow)?;
        let available_to_burn = account
            .minted
            .checked_sub(account.burned)
            .ok_or(TokenizationError::InvalidState)?;
        if next_pending_burn > available_to_burn {
            return Err(TokenizationError::BurnExceedsSupply);
        }
        let intent = SupplyIntent {
            intent_id: request.intent_id,
            operation_id: request.operation_id,
            token_series_id: series.token_series_id,
            series_id: series.series_id,
            issuance_id: request.issuance_id,
            receivable_asset_id: series.receivable_asset_id,
            change: SupplyChange::Burn {
                units: request.units,
                holder_commitment: request.holder_commitment,
                tranche_id: request.tranche_id,
                reason: request.reason,
            },
            authorization_digest: authorization.authorization_digest,
            created_at: now,
        };
        self.record_intent(intent.clone())?;
        let account = self
            .accounts
            .get_mut(&id_key(&request.issuance_id))
            .ok_or(TokenizationError::InvalidState)?;
        account.pending_burn = account
            .pending_burn
            .checked_add(request.units)
            .ok_or(TokenizationError::ArithmeticOverflow)?;
        Ok(intent)
    }

    fn settle_applied(
        &mut self,
        key: &str,
        account_key: &str,
        intent_id: &Identifier,
        change: &SupplyChange,
        receipt: SupplyReceipt,
    ) -> Result<SupplyReceipt, TokenizationError> {
        if receipt.intent_id != *intent_id
            || receipt.receipt_digest == ZERO
            || !valid_time(receipt.finalized_at)
        {
            return Err(TokenizationError::InvalidReceipt);
        }
        let units = change.units();
        let account = self
            .accounts
            .get_mut(account_key)
            .ok_or(TokenizationError::InvalidState)?;
        match change {
            SupplyChange::Mint { .. } => {
                let next_pending = account
                    .pending_mint
                    .checked_sub(units)
                    .ok_or(TokenizationError::InvalidState)?;
                let next_minted = account
                    .minted
                    .checked_add(units)
                    .ok_or(TokenizationError::ArithmeticOverflow)?;
                account.pending_mint = next_pending;
                account.minted = next_minted;
            }
            SupplyChange::Burn { .. } => {
                let next_pending = account
                    .pending_burn
                    .checked_sub(units)
                    .ok_or(TokenizationError::InvalidState)?;
                let next_burned = account
                    .burned
                    .checked_add(units)
                    .ok_or(TokenizationError::ArithmeticOverflow)?;
                account.pending_burn = next_pending;
                account.burned = next_burned;
            }
        }
        self.intents
            .get_mut(key)
            .ok_or(TokenizationError::InvalidState)?
            .status = IntentStatus::Applied {
            receipt: receipt.clone(),
        };
        Ok(receipt)
    }

    fn settle_rejected(
        &mut self,
        key: &str,
        account_key: &str,
        change: &SupplyChange,
        rejection: LedgerRejection,
    ) -> Result<(), TokenizationError> {
        let units = change.units();
        let account = self
            .accounts
            .get_mut(account_key)
            .ok_or(TokenizationError::InvalidState)?;
        match change {
            SupplyChange::Mint { .. } => {
                account.pending_mint = account
                    .pending_mint
                    .checked_sub(units)
                    .ok_or(TokenizationError::InvalidState)?;
            }
            SupplyChange::Burn { .. } => {
                account.pending_burn = account
                    .pending_burn
                    .checked_sub(units)
                    .ok_or(TokenizationError::InvalidState)?;
            }
        }
        self.intents
            .get_mut(key)
            .ok_or(TokenizationError::InvalidState)?
            .status = IntentStatus::Rejected { rejection };
        Ok(())
    }

    /// Marks a `Pending` intent as in-flight (`OutcomeUnknown`) so a host can
    /// durably persist the book BEFORE invoking `AssetLedgerPort::apply_supply_intent`.
    /// On restart after a crash during dispatch, `submit` / `reconcile_intent`
    /// queries authoritative ledger status instead of double-submitting.
    pub fn mark_submitting(
        &mut self,
        intent_id: &Identifier,
    ) -> Result<SupplyIntent, TokenizationError> {
        let key = id_key(intent_id);
        let recorded = self
            .intents
            .get_mut(&key)
            .ok_or(TokenizationError::UnknownIntent)?;
        match &recorded.status {
            IntentStatus::Pending => {
                recorded.status = IntentStatus::OutcomeUnknown {
                    detail: "submission in flight".into(),
                };
                Ok(recorded.intent.clone())
            }
            IntentStatus::OutcomeUnknown { .. } => Err(TokenizationError::IntentOutcomeUnknown),
            IntentStatus::Applied { .. } => Err(TokenizationError::Replay),
            IntentStatus::Rejected { .. } => Err(TokenizationError::IntentRejected),
        }
    }

    /// Hands a pending intent to the ledger and records what it returned.
    /// Re-submitting an applied intent returns its receipt without touching
    /// the ledger again; an indeterminate `OutcomeUnknown` keeps units reserved
    /// and reconciles via `query_intent_status` without blind resubmission.
    ///
    /// For crash-safe durable hosts, prefer [`Self::submit_durable`] which
    /// invokes a persistence callback before the external ledger call leaves
    /// the process.
    pub fn submit<P: AssetLedgerPort>(
        &mut self,
        intent_id: &Identifier,
        ledger: &mut P,
    ) -> Result<SupplyReceipt, TokenizationError> {
        self.submit_durable(intent_id, ledger, |_| Ok(()))
    }

    /// Crash-safe submission: marks the intent `OutcomeUnknown` ("submission in
    /// flight") and calls `persist_before_dispatch(self)` BEFORE invoking
    /// `ledger.apply_supply_intent`. If the process crashes mid-dispatch, the
    /// reloaded book starts in `OutcomeUnknown` and reconciles via
    /// `query_intent_status` without double-submitting.
    pub fn submit_durable<P: AssetLedgerPort, F>(
        &mut self,
        intent_id: &Identifier,
        ledger: &mut P,
        mut persist_before_dispatch: F,
    ) -> Result<SupplyReceipt, TokenizationError>
    where
        F: FnMut(&Self) -> Result<(), TokenizationError>,
    {
        let key = id_key(intent_id);
        let recorded = self
            .intents
            .get(&key)
            .ok_or(TokenizationError::UnknownIntent)?
            .clone();
        match recorded.status {
            IntentStatus::Applied { receipt } => return Ok(receipt),
            IntentStatus::Rejected { .. } => return Err(TokenizationError::IntentRejected),
            IntentStatus::OutcomeUnknown { .. } => return self.reconcile_intent(intent_id, ledger),
            IntentStatus::Pending => {}
        }
        // Mark in-flight before persisting and dispatching so any crash/abort
        // leaves the intent in OutcomeUnknown rather than Pending.
        self.intents
            .get_mut(&key)
            .ok_or(TokenizationError::InvalidState)?
            .status = IntentStatus::OutcomeUnknown {
            detail: "submission in flight".into(),
        };
        if let Err(err) = persist_before_dispatch(self) {
            if let Some(entry) = self.intents.get_mut(&key) {
                entry.status = IntentStatus::Pending;
            }
            return Err(err);
        }
        let account_key = id_key(&recorded.intent.issuance_id);
        match ledger.apply_supply_intent(&recorded.intent) {
            LedgerApplyOutcome::Applied { receipt } => self.settle_applied(
                &key,
                &account_key,
                intent_id,
                &recorded.intent.change,
                receipt,
            ),
            LedgerApplyOutcome::Rejected { rejection } => {
                self.settle_rejected(&key, &account_key, &recorded.intent.change, rejection)?;
                Err(TokenizationError::IntentRejected)
            }
            LedgerApplyOutcome::OutcomeUnknown { detail } => {
                self.intents
                    .get_mut(&key)
                    .ok_or(TokenizationError::InvalidState)?
                    .status = IntentStatus::OutcomeUnknown { detail };
                Err(TokenizationError::IntentOutcomeUnknown)
            }
        }
    }

    /// Queries the authoritative ledger to resolve a `Pending` or
    /// `OutcomeUnknown` intent without resending it. Units stay reserved until
    /// the ledger confirms either `Applied` or `Rejected`.
    pub fn reconcile_intent<P: AssetLedgerPort>(
        &mut self,
        intent_id: &Identifier,
        ledger: &P,
    ) -> Result<SupplyReceipt, TokenizationError> {
        let key = id_key(intent_id);
        let recorded = self
            .intents
            .get(&key)
            .ok_or(TokenizationError::UnknownIntent)?
            .clone();
        match recorded.status {
            IntentStatus::Applied { receipt } => return Ok(receipt),
            IntentStatus::Rejected { .. } => return Err(TokenizationError::IntentRejected),
            IntentStatus::Pending | IntentStatus::OutcomeUnknown { .. } => {}
        }
        let account_key = id_key(&recorded.intent.issuance_id);
        match ledger.query_intent_status(intent_id) {
            LedgerIntentStatus::Applied { receipt } => self.settle_applied(
                &key,
                &account_key,
                intent_id,
                &recorded.intent.change,
                receipt,
            ),
            LedgerIntentStatus::Rejected { rejection } => {
                self.settle_rejected(&key, &account_key, &recorded.intent.change, rejection)?;
                Err(TokenizationError::IntentRejected)
            }
            LedgerIntentStatus::PendingOrUnknown { detail } => {
                self.intents
                    .get_mut(&key)
                    .ok_or(TokenizationError::InvalidState)?
                    .status = IntentStatus::OutcomeUnknown { detail };
                Err(TokenizationError::IntentOutcomeUnknown)
            }
        }
    }

    /// Freezes an open series, reopens a frozen one, or closes a series whose
    /// units are all burned.
    pub fn set_status(
        &mut self,
        operation_id: Identifier,
        token_series_id: &Identifier,
        status: TokenSeriesStatus,
    ) -> Result<(), TokenizationError> {
        self.ensure_operation_unused(&operation_id)?;
        let outstanding = self.outstanding_units(token_series_id);
        let series = self.token_series(token_series_id)?;
        let allowed = match (series.status, status) {
            (TokenSeriesStatus::Open, TokenSeriesStatus::Frozen)
            | (TokenSeriesStatus::Frozen, TokenSeriesStatus::Open) => true,
            (TokenSeriesStatus::Open | TokenSeriesStatus::Frozen, TokenSeriesStatus::Redeemed) => {
                outstanding == 0 && self.pending_units(token_series_id)? == 0
            }
            _ => false,
        };
        if !allowed {
            return Err(TokenizationError::TokenSeriesUnavailable);
        }
        self.consume_operation(&operation_id)?;
        self.token_series
            .get_mut(&id_key(token_series_id))
            .ok_or(TokenizationError::InvalidState)?
            .status = status;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), TokenizationError> {
        for (key, series) in &self.token_series {
            let mut initial = series.clone();
            initial.status = TokenSeriesStatus::Open;
            initial.validate_initial()?;
            if key != &id_key(&series.token_series_id) {
                return Err(TokenizationError::InvalidState);
            }
        }
        let mut authorized_by_series: BTreeMap<Identifier, u64> = BTreeMap::new();
        for (key, authorization) in &self.authorizations {
            authorization.statement()?;
            let series = self.token_series(&authorization.token_series_id)?;
            if key != &id_key(&authorization.issuance_id)
                || series.series_id != authorization.series_id
                || !self.accounts.contains_key(key)
            {
                return Err(TokenizationError::InvalidState);
            }
            let total = authorized_by_series
                .entry(authorization.token_series_id)
                .or_default();
            *total = total
                .checked_add(authorization.authorized_units)
                .ok_or(TokenizationError::ArithmeticOverflow)?;
            if *total > series.issuance_cap_units {
                return Err(TokenizationError::InvalidState);
            }
        }
        let mut expected: BTreeMap<String, SupplyAccount> = self
            .authorizations
            .iter()
            .map(|(key, authorization)| {
                (
                    key.clone(),
                    SupplyAccount {
                        authorized_units: authorization.authorized_units,
                        ..SupplyAccount::default()
                    },
                )
            })
            .collect();
        for (key, recorded) in &self.intents {
            recorded.intent.statement()?;
            let authorization = self.authorization(&recorded.intent.issuance_id)?;
            let series = self.token_series(&recorded.intent.token_series_id)?;
            if key != &id_key(&recorded.intent.intent_id)
                || authorization.token_series_id != recorded.intent.token_series_id
                || authorization.authorization_digest != recorded.intent.authorization_digest
                || series.series_id != recorded.intent.series_id
                || series.receivable_asset_id != recorded.intent.receivable_asset_id
                || !self
                    .used_operations
                    .contains(&id_key(&recorded.intent.operation_id))
            {
                return Err(TokenizationError::InvalidState);
            }
            let account = expected
                .get_mut(&id_key(&recorded.intent.issuance_id))
                .ok_or(TokenizationError::InvalidState)?;
            let units = recorded.intent.change.units();
            match (&recorded.intent.change, &recorded.status) {
                (
                    SupplyChange::Mint { .. },
                    IntentStatus::Pending | IntentStatus::OutcomeUnknown { .. },
                ) => {
                    account.pending_mint = account
                        .pending_mint
                        .checked_add(units)
                        .ok_or(TokenizationError::ArithmeticOverflow)?;
                }
                (SupplyChange::Mint { .. }, IntentStatus::Applied { .. }) => {
                    account.minted = account
                        .minted
                        .checked_add(units)
                        .ok_or(TokenizationError::ArithmeticOverflow)?;
                }
                (
                    SupplyChange::Burn { .. },
                    IntentStatus::Pending | IntentStatus::OutcomeUnknown { .. },
                ) => {
                    account.pending_burn = account
                        .pending_burn
                        .checked_add(units)
                        .ok_or(TokenizationError::ArithmeticOverflow)?;
                }
                (SupplyChange::Burn { .. }, IntentStatus::Applied { .. }) => {
                    account.burned = account
                        .burned
                        .checked_add(units)
                        .ok_or(TokenizationError::ArithmeticOverflow)?;
                }
                (_, IntentStatus::Rejected { .. }) => {}
            }
        }
        for (key, account) in &expected {
            let committed_burn = account
                .burned
                .checked_add(account.pending_burn)
                .ok_or(TokenizationError::ArithmeticOverflow)?;
            if self.accounts.get(key) != Some(account)
                || account.committed_mint()? > account.authorized_units
                || committed_burn > account.minted
            {
                return Err(TokenizationError::InvalidState);
            }
        }
        if self.accounts.len() != expected.len() {
            return Err(TokenizationError::InvalidState);
        }
        Ok(())
    }

    fn check_tranche(
        &self,
        series: &TokenSeries,
        tranche_id: Option<Identifier>,
    ) -> Result<(), TokenizationError> {
        match (series.tranches.is_empty(), tranche_id) {
            (true, None) => Ok(()),
            (true, Some(_)) | (false, None) => Err(TokenizationError::UnknownTranche),
            (false, Some(id)) => series
                .tranche(&id)
                .map(|_| ())
                .ok_or(TokenizationError::UnknownTranche),
        }
    }

    fn tranche_committed_mint(
        &self,
        token_series_id: &Identifier,
        tranche_id: &Identifier,
    ) -> Result<u64, TokenizationError> {
        self.intents
            .values()
            .filter(|recorded| {
                recorded.intent.token_series_id == *token_series_id
                    && !matches!(recorded.status, IntentStatus::Rejected { .. })
            })
            .filter_map(|recorded| match &recorded.intent.change {
                SupplyChange::Mint {
                    units,
                    tranche_id: Some(id),
                    ..
                } if id == tranche_id => Some(*units),
                _ => None,
            })
            .try_fold(0u64, |acc, units| {
                acc.checked_add(units)
                    .ok_or(TokenizationError::ArithmeticOverflow)
            })
    }

    fn pending_units(&self, token_series_id: &Identifier) -> Result<u64, TokenizationError> {
        self.authorizations
            .values()
            .filter(|authorization| authorization.token_series_id == *token_series_id)
            .filter_map(|authorization| self.accounts.get(&id_key(&authorization.issuance_id)))
            .try_fold(0u64, |acc, account| {
                let both = account
                    .pending_mint
                    .checked_add(account.pending_burn)
                    .ok_or(TokenizationError::ArithmeticOverflow)?;
                acc.checked_add(both)
                    .ok_or(TokenizationError::ArithmeticOverflow)
            })
    }

    fn record_intent(&mut self, intent: SupplyIntent) -> Result<(), TokenizationError> {
        intent.statement()?;
        let key = id_key(&intent.intent_id);
        if self.intents.contains_key(&key) {
            return Err(TokenizationError::Replay);
        }
        self.consume_operation(&intent.operation_id)?;
        self.intents.insert(
            key,
            RecordedIntent {
                intent,
                status: IntentStatus::Pending,
            },
        );
        Ok(())
    }

    fn ensure_operation_unused(&self, operation_id: &Identifier) -> Result<(), TokenizationError> {
        if *operation_id == ZERO || self.used_operations.contains(&id_key(operation_id)) {
            return Err(TokenizationError::Replay);
        }
        Ok(())
    }

    fn consume_operation(&mut self, operation_id: &Identifier) -> Result<(), TokenizationError> {
        self.ensure_operation_unused(operation_id)?;
        self.used_operations.insert(id_key(operation_id));
        Ok(())
    }
}
