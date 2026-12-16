use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenSeriesStatus {
    /// Authorizations, mints, and burns are accepted.
    Open,
    /// No new authorization or mint; burns still settle outstanding units.
    Frozen,
    /// Every unit has been burned; terminal.
    Redeemed,
}

/// Who may take a unit from its current holder. The restriction is evaluated
/// by the distribution boundary; the ledger enforces the resulting lock.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum TransferRestriction {
    NonTransferable,
    IssuerRepurchaseOnly {
        issuer_commitment: Commitment,
    },
    QualifiedHolders {
        eligibility_policy_digest: Commitment,
    },
    Unrestricted,
}

impl TransferRestriction {
    pub(super) fn validate(&self) -> Result<(), TokenizationError> {
        match self {
            Self::IssuerRepurchaseOnly { issuer_commitment } if *issuer_commitment == ZERO => {
                Err(TokenizationError::InvalidTokenSeries)
            }
            Self::QualifiedHolders {
                eligibility_policy_digest,
            } if *eligibility_policy_digest == ZERO => Err(TokenizationError::InvalidTokenSeries),
            _ => Ok(()),
        }
    }

    /// Whether a holder other than the issuer may ever receive a unit.
    pub fn permits_secondary_transfer(&self) -> bool {
        matches!(self, Self::QualifiedHolders { .. } | Self::Unrestricted)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RedemptionCondition {
    /// The stream closed with the receivable paid: units redeem for cash.
    StreamClosed,
    /// A guarantee claim settled: units redeem against the recovery.
    GuaranteeClaimSettled,
    /// The series reached maturity.
    Maturity,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BurnReason {
    Redemption,
    GuaranteeClaim,
    /// The issuer withdraws units it still holds before any transfer.
    Cancellation,
}

/// One loss-layer class of a series. Tranche caps partition the issuance cap.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tranche {
    pub tranche_id: Identifier,
    pub loss_layer: LossLayer,
    pub unit_cap: u64,
}

/// The token definition of one Aethel receivable series.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TokenSeries {
    pub token_series_id: Identifier,
    /// The Aethel `ReceivableSeries` this tokenizes.
    pub series_id: Identifier,
    /// The DeFMI asset the series' notes and these units live under.
    pub receivable_asset_id: Identifier,
    pub aethel_domain_id: Identifier,
    pub issuer_participant_id: Identifier,
    /// Units per whole receivable: 1 for an indivisible token.
    pub units_per_receivable: u64,
    /// Total units that may ever be authorized across the series' issuances.
    pub issuance_cap_units: u64,
    /// Empty for a single class; otherwise the caps sum to the issuance cap.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tranches: Vec<Tranche>,
    pub transfer_restriction: TransferRestriction,
    pub redemption: Vec<RedemptionCondition>,
    pub valid_from: u64,
    pub maturity: u64,
    pub status: TokenSeriesStatus,
}

impl TokenSeries {
    pub fn validate_initial(&self) -> Result<(), TokenizationError> {
        if [
            self.token_series_id,
            self.series_id,
            self.receivable_asset_id,
            self.aethel_domain_id,
            self.issuer_participant_id,
        ]
        .contains(&ZERO)
            || self.units_per_receivable == 0
            || self.issuance_cap_units == 0
            || self.redemption.is_empty()
            || !valid_window(self.valid_from, self.maturity)
            || self.status != TokenSeriesStatus::Open
        {
            return Err(TokenizationError::InvalidTokenSeries);
        }
        self.transfer_restriction.validate()?;
        let conditions = self.redemption.iter().collect::<BTreeSet<_>>();
        if conditions.len() != self.redemption.len() {
            return Err(TokenizationError::InvalidTokenSeries);
        }
        let mut ids = BTreeSet::new();
        let mut total: u64 = 0;
        for tranche in &self.tranches {
            if tranche.tranche_id == ZERO
                || tranche.unit_cap == 0
                || !ids.insert(tranche.tranche_id)
            {
                return Err(TokenizationError::InvalidTokenSeries);
            }
            total = total
                .checked_add(tranche.unit_cap)
                .ok_or(TokenizationError::ArithmeticOverflow)?;
        }
        if !self.tranches.is_empty() && total != self.issuance_cap_units {
            return Err(TokenizationError::InvalidTokenSeries);
        }
        Ok(())
    }

    /// The token series must describe exactly the Aethel series it names, and
    /// must not promise more transferability than the series policy allows.
    pub fn bound_to(&self, series: &ReceivableSeries) -> Result<(), TokenizationError> {
        if series.series_id != self.series_id
            || series.receivable_asset_id != self.receivable_asset_id
            || series.aethel_domain_id != self.aethel_domain_id
            || series.issuer_participant_id != self.issuer_participant_id
            || series.maturity != self.maturity
            || (!series.policy.allow_secondary_transfer
                && self.transfer_restriction.permits_secondary_transfer())
        {
            return Err(TokenizationError::SeriesMismatch);
        }
        Ok(())
    }

    pub fn tranche(&self, tranche_id: &Identifier) -> Option<&Tranche> {
        self.tranches
            .iter()
            .find(|tranche| tranche.tranche_id == *tranche_id)
    }

    pub(super) fn permits_burn(&self, reason: BurnReason) -> bool {
        match reason {
            BurnReason::Cancellation => true,
            BurnReason::Redemption => self.redemption.iter().any(|condition| {
                matches!(
                    condition,
                    RedemptionCondition::StreamClosed | RedemptionCondition::Maturity
                )
            }),
            BurnReason::GuaranteeClaim => self
                .redemption
                .contains(&RedemptionCondition::GuaranteeClaimSettled),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegisterTokenSeries {
    pub operation_id: Identifier,
    pub token_series: TokenSeries,
}

impl RegisterTokenSeries {
    pub fn statement(&self) -> Result<Commitment, TokenizationError> {
        if self.operation_id == ZERO {
            return Err(TokenizationError::InvalidTokenSeries);
        }
        self.token_series.validate_initial()?;
        Ok(digest(TOKEN_SERIES_DOMAIN, self)?)
    }
}

/// The unit count a host opened for one Aethel issuance. The settlement rail
/// verified the issuance, whose instruction relates the committed face value
/// to these units; `authorization_digest` is that instruction digest, so the
/// authorization cannot be detached from the issuance that proved it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuanceAuthorization {
    pub operation_id: Identifier,
    pub issuance_id: Identifier,
    pub token_series_id: Identifier,
    pub series_id: Identifier,
    pub receivable_reference: Identifier,
    pub face_value_commitment: Commitment,
    pub authorized_units: u64,
    pub authorization_digest: Commitment,
    pub authorized_at: u64,
}

impl IssuanceAuthorization {
    pub fn statement(&self) -> Result<Commitment, TokenizationError> {
        if [
            self.operation_id,
            self.issuance_id,
            self.token_series_id,
            self.series_id,
            self.receivable_reference,
            self.face_value_commitment,
            self.authorization_digest,
        ]
        .contains(&ZERO)
            || self.authorized_units == 0
            || !valid_time(self.authorized_at)
        {
            return Err(TokenizationError::InvalidAuthorization);
        }
        Ok(digest(ISSUANCE_AUTHORIZATION_DOMAIN, self)?)
    }

    /// The authorization must name exactly the Aethel issuance it opens.
    pub fn bound_to(&self, issuance: &ReceivableIssuance) -> Result<(), TokenizationError> {
        if issuance.issuance_id != self.issuance_id
            || issuance.series_id != self.series_id
            || issuance.receivable_reference != self.receivable_reference
            || issuance.face_value_commitment != self.face_value_commitment
            || issuance.evidence.instruction_digest != self.authorization_digest
        {
            return Err(TokenizationError::IssuanceMismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum SupplyChange {
    Mint {
        units: u64,
        recipient_commitment: Commitment,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tranche_id: Option<Identifier>,
    },
    Burn {
        units: u64,
        holder_commitment: Commitment,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tranche_id: Option<Identifier>,
        reason: BurnReason,
    },
}

impl SupplyChange {
    pub fn units(&self) -> u64 {
        match self {
            Self::Mint { units, .. } | Self::Burn { units, .. } => *units,
        }
    }

    pub(super) fn tranche_id(&self) -> Option<Identifier> {
        match self {
            Self::Mint { tranche_id, .. } | Self::Burn { tranche_id, .. } => *tranche_id,
        }
    }

    pub(super) fn subject(&self) -> Commitment {
        match self {
            Self::Mint {
                recipient_commitment,
                ..
            } => *recipient_commitment,
            Self::Burn {
                holder_commitment, ..
            } => *holder_commitment,
        }
    }
}

/// A validated command to the external asset ledger. Every intent names the
/// series and the issuance whose authorization it draws on.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupplyIntent {
    pub intent_id: Identifier,
    pub operation_id: Identifier,
    pub token_series_id: Identifier,
    pub series_id: Identifier,
    pub issuance_id: Identifier,
    pub receivable_asset_id: Identifier,
    pub change: SupplyChange,
    pub authorization_digest: Commitment,
    pub created_at: u64,
}

impl SupplyIntent {
    pub fn statement(&self) -> Result<Commitment, TokenizationError> {
        if [
            self.intent_id,
            self.operation_id,
            self.token_series_id,
            self.series_id,
            self.issuance_id,
            self.receivable_asset_id,
            self.authorization_digest,
            self.change.subject(),
        ]
        .contains(&ZERO)
            || self.change.tranche_id() == Some(ZERO)
            || self.change.units() == 0
            || !valid_time(self.created_at)
        {
            return Err(TokenizationError::InvalidIntent);
        }
        Ok(digest(SUPPLY_INTENT_DOMAIN, self)?)
    }
}

/// What the ledger returns for an applied intent.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupplyReceipt {
    pub intent_id: Identifier,
    pub receipt_digest: Commitment,
    pub ledger_sequence: u64,
    pub finalized_at: u64,
}

/// The ledger refused an intent. The reason is the ledger's; this crate only
/// records that the units were not created or destroyed.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LedgerRejection {
    pub reason_digest: Commitment,
    pub rejected_at: u64,
}

/// Outcome returned by [`AssetLedgerPort::apply_supply_intent`].
///
/// Distinguishes an authoritative ledger rejection from an indeterminate
/// transport/timeout failure (`OutcomeUnknown`), where units MUST remain
/// reserved until [`AssetLedgerPort::query_intent_status`] confirms finality.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "outcome")]
pub enum LedgerApplyOutcome {
    Applied { receipt: SupplyReceipt },
    Rejected { rejection: LedgerRejection },
    OutcomeUnknown { detail: String },
}

/// Authoritative status query returned by [`AssetLedgerPort::query_intent_status`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum LedgerIntentStatus {
    Applied { receipt: SupplyReceipt },
    Rejected { rejection: LedgerRejection },
    PendingOrUnknown { detail: String },
}

/// The boundary to the authoritative asset ledger (DeFMI). The implementation
/// owns balances and ownership; this crate never reads them back.
pub trait AssetLedgerPort {
    fn apply_supply_intent(&mut self, intent: &SupplyIntent) -> LedgerApplyOutcome;

    fn query_intent_status(&self, intent_id: &Identifier) -> LedgerIntentStatus;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum IntentStatus {
    Pending,
    /// Submitted to the ledger, but the final outcome is uncertain. Units stay
    /// reserved (`pending_mint`/`pending_burn`) until `reconcile_intent`
    /// observes an authoritative `Applied` or `Rejected` status.
    OutcomeUnknown {
        detail: String,
    },
    Applied {
        receipt: SupplyReceipt,
    },
    Rejected {
        rejection: LedgerRejection,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RecordedIntent {
    pub intent: SupplyIntent,
    pub status: IntentStatus,
}

/// Supply accounting for one issuance: the cap and the units that have been
/// or are being created against it. No holder appears here.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SupplyAccount {
    pub authorized_units: u64,
    pub pending_mint: u64,
    pub minted: u64,
    pub pending_burn: u64,
    pub burned: u64,
}

impl SupplyAccount {
    /// Units that exist on the ledger.
    pub fn outstanding(&self) -> u64 {
        self.minted.saturating_sub(self.burned)
    }

    pub(super) fn committed_mint(&self) -> Result<u64, TokenizationError> {
        self.pending_mint
            .checked_add(self.minted)
            .ok_or(TokenizationError::ArithmeticOverflow)
    }
}
