use super::*;

impl AethelBook {
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
            && self.streams.is_empty()
            && self.series.is_empty()
            && self.confidential_subjects.is_empty()
            && self.credit_decisions.is_empty()
            && self.guarantees.is_empty()
            && self.funding_quotes.is_empty()
            && self.issuances.is_empty()
            && self.default_attestations.is_empty()
            && self.guarantee_claims.is_empty()
            && self.guarantee_releases.is_empty()
            && self.used_operations.is_empty()
            && self.used_provider_nonces.is_empty()
            && self.used_allocation_nullifiers.is_empty()
            && self.used_subject_nullifiers.is_empty()
            && self.used_presentations.is_empty()
    }

    pub fn confidential_subject(
        &self,
        request_id: &Identifier,
    ) -> Option<&ConfidentialSubjectBinding> {
        self.confidential_subjects.get(&id_key(request_id))
    }

    pub fn root(&self) -> Result<[u8; 32], AethelError> {
        self.validate()?;
        digest(BOOK_DOMAIN, self)
    }

    pub fn provider(&self, provider_id: &Identifier) -> Result<&ProviderDefinition, AethelError> {
        self.providers
            .get(&id_key(provider_id))
            .ok_or(AethelError::UnknownProvider)
    }

    pub fn stream(&self, stream_id: &Identifier) -> Result<&RegisteredStream, AethelError> {
        self.streams
            .get(&id_key(stream_id))
            .ok_or(AethelError::UnknownStream)
    }

    pub fn register_provider(
        &mut self,
        request: RegisterProvider,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.statement()?;
        if now < request.provider.valid_from || now > request.provider.valid_until {
            return Err(AethelError::OutsideValidityWindow);
        }
        request.provider.artifact_key.valid_at(now)?;
        let key = id_key(&request.provider.provider_id);
        if self.providers.contains_key(&key) {
            return Err(AethelError::DuplicateProvider);
        }
        self.consume_operation(&request.operation_id)?;
        self.providers.insert(key, request.provider);
        Ok(statement)
    }

    /// Retires the provider's current artifact key and installs the next one.
    /// The request proves possession of the next key; whether this provider
    /// may rotate at all is the application's decision (the VM ties it to the
    /// participant's governance-rotated quote key). Artifacts already recorded
    /// under the retired key stay in the book; it signs nothing new.
    pub fn rotate_provider_key(
        &mut self,
        request: RotateProviderKey,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.verify_possession()?;
        self.ensure_operation_unused(&request.operation_id)?;
        let provider = self.provider(&request.provider_id)?;
        provider.validate()?;
        if provider.status == ProviderStatus::Revoked {
            return Err(AethelError::ProviderRevoked);
        }
        if !signed_time_has_arrived(request.rotated_at, now)
            || now < provider.valid_from
            || now > provider.valid_until
            || request.next_artifact_key.valid_at(now).is_err()
        {
            return Err(AethelError::OutsideValidityWindow);
        }
        if provider.sequence != request.expected_sequence {
            return Err(AethelError::StaleSequence);
        }
        if provider
            .signing_keys()
            .any(|key| key == request.next_public_key)
            || !provider
                .artifact_key
                .valid_successor(&request.next_artifact_key)
            || provider
                .retired_keys
                .iter()
                .map(|key| &key.artifact_key)
                .chain(std::iter::once(&provider.artifact_key))
                .any(|key| key.shares_component(&request.next_artifact_key))
        {
            return Err(AethelError::InvalidProviderKey);
        }
        // Validate the complete successor before changing persisted state.
        let mut successor = provider.clone();
        successor.retired_keys.push(RetiredProviderKey {
            public_key: successor.public_key,
            artifact_key: successor.artifact_key.clone(),
            retired_at: now,
        });
        successor.public_key = request.next_public_key;
        successor.artifact_key = request.next_artifact_key;
        successor.sequence = successor
            .sequence
            .checked_add(1)
            .ok_or(AethelError::ArithmeticOverflow)?;
        successor.validate()?;
        self.providers
            .insert(id_key(&request.provider_id), successor);
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    /// Suspends, reinstates, or revokes a provider. Revocation is terminal.
    /// Nothing already recorded is removed: a suspended or revoked provider's
    /// past artifacts stay verifiable, and it can sign no new ones.
    pub fn set_provider_status(
        &mut self,
        request: SetProviderStatus,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.statement()?;
        self.ensure_operation_unused(&request.operation_id)?;
        let provider = self.provider(&request.provider_id)?;
        if provider.status == ProviderStatus::Revoked {
            return Err(AethelError::ProviderRevoked);
        }
        if !signed_time_has_arrived(request.effective_at, now) {
            return Err(AethelError::OutsideValidityWindow);
        }
        if provider.sequence != request.expected_sequence {
            return Err(AethelError::StaleSequence);
        }
        if provider.status == request.status {
            return Err(AethelError::InvalidProvider);
        }
        let provider = self
            .providers
            .get_mut(&id_key(&request.provider_id))
            .ok_or(AethelError::UnknownProvider)?;
        provider.status = request.status;
        provider.sequence = provider
            .sequence
            .checked_add(1)
            .ok_or(AethelError::ArithmeticOverflow)?;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    pub fn register_stream(
        &mut self,
        request: RegisterStream,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.statement()?;
        let provider = self.active_provider(
            &request.attestor_provider_id,
            ProviderCapability::StreamAttestor,
            now,
        )?;
        provider.verify_new_signature(&statement, &request.signature, now)?;
        let key = id_key(&request.state.stream_id);
        if self.streams.contains_key(&key) {
            return Err(AethelError::DuplicateStream);
        }
        self.ensure_operation_unused(&request.operation_id)?;
        self.streams.insert(
            key,
            RegisteredStream {
                attestor_provider_id: request.attestor_provider_id,
                state: request.state,
            },
        );
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    pub fn transition_stream(
        &mut self,
        request: StreamTransition,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.statement()?;
        let provider = self.active_provider(
            &request.attestor_provider_id,
            ProviderCapability::StreamAttestor,
            now,
        )?;
        provider.verify_new_signature(&statement, &request.signature, now)?;
        self.ensure_operation_unused(&request.operation_id)?;
        let key = id_key(&request.after_state.stream_id);
        let current = self.streams.get(&key).ok_or(AethelError::UnknownStream)?;
        if current.attestor_provider_id != request.attestor_provider_id
            || current.state.root()? != request.before_state_root
            || !current.state.valid_source_successor(&request.after_state)
        {
            return Err(AethelError::InvalidStreamTransition);
        }
        self.streams
            .get_mut(&key)
            .ok_or(AethelError::UnknownStream)?
            .state = request.after_state;
        self.consume_operation(&request.operation_id)?;
        Ok(statement)
    }

    pub fn register_series(
        &mut self,
        request: RegisterSeries,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = request.statement()?;
        let stream = self.stream(&request.series.stream_id)?;
        if stream.state.settlement_asset_id == request.series.receivable_asset_id
            || !request
                .series
                .policy
                .admits_stream_kind(&stream.state.kind_digest)
            || now < request.series.valid_from
            || now > request.series.maturity
        {
            return Err(AethelError::InvalidSeries);
        }
        let key = id_key(&request.series.series_id);
        if self.series.contains_key(&key)
            || self
                .series
                .values()
                .any(|series| series.receivable_asset_id == request.series.receivable_asset_id)
        {
            return Err(AethelError::DuplicateSeries);
        }
        self.consume_operation(&request.operation_id)?;
        self.series.insert(key, request.series);
        Ok(statement)
    }

    pub fn record_credit_decision(
        &mut self,
        decision: CreditDecision,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = decision.statement()?;
        let provider = self.active_provider(
            &decision.provider_id,
            ProviderCapability::CreditAssessor,
            now,
        )?;
        provider.verify_new_signature(&statement, &decision.signature, now)?;
        self.ensure_series_state(
            &decision.series_id,
            decision.stream_state_version,
            decision.stream_state_root,
            now,
        )?;
        if decision.valid_until < now
            || decision.valid_until > provider.valid_until
            || decision.valid_until > self.series(&decision.series_id)?.maturity
        {
            return Err(AethelError::OutsideValidityWindow);
        }
        self.validate_credit_subject_binding(&decision)?;
        self.ensure_artifact_ids_unused(
            &decision.operation_id,
            &decision.provider_id,
            &decision.nonce,
            &decision.decision_id,
            &self.credit_decisions,
        )?;
        self.credit_decisions
            .insert(id_key(&decision.decision_id), decision.clone());
        self.consume_provider_artifact(
            &decision.operation_id,
            &decision.provider_id,
            &decision.nonce,
        )?;
        Ok(statement)
    }

    /// Exact request a holder must satisfy at the qualification port for
    /// `artifact`, vouched for by the credential-issuer provider
    /// `issuer_provider_id`.
    pub fn qualification_request(
        &self,
        artifact: ConfidentialArtifact<'_>,
        issuer_provider_id: Identifier,
    ) -> Result<QualificationRequest, AethelError> {
        artifact.qualification_request(self.series(&artifact.series_id())?, issuer_provider_id)
    }

    /// Atomically verifies the holder's presentation at the qualification
    /// port for this exact decision, binds or matches the anonymous line, and
    /// records the provider-signed credit decision that uses it.
    /// `issuer_provider_id` is the credential-issuer provider the presentation
    /// claims; the port must agree.
    pub fn record_confidential_credit_decision<Q: QualificationPort>(
        &mut self,
        port: &Q,
        issuer_provider_id: Identifier,
        presentation: &Q::Presentation,
        decision: CreditDecision,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let mut next = self.clone();
        let binding = next.verify_subject_presentation(
            port,
            issuer_provider_id,
            presentation,
            ConfidentialArtifact::CreditDecision(&decision),
            now,
        )?;
        next.bind_or_match_confidential_subject(binding, now)?;
        let statement = next.record_credit_decision(decision, now)?;
        *self = next;
        Ok(statement)
    }

    /// Records a guarantor-signed commitment after `rail` has verified that
    /// the backing it names is live and the provider's.
    pub fn record_guarantee<R: SettlementRail>(
        &mut self,
        rail: &R,
        guarantee: GuaranteeCommitment,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = guarantee.statement()?;
        let provider =
            self.active_provider(&guarantee.provider_id, ProviderCapability::Guarantor, now)?;
        provider.verify_new_signature(&statement, &guarantee.signature, now)?;
        let stream = self.ensure_series_state(
            &guarantee.series_id,
            guarantee.stream_state_version,
            guarantee.stream_state_root,
            now,
        )?;
        let series = self.series(&guarantee.series_id)?;
        if guarantee.valid_until < now
            || guarantee.valid_until > provider.valid_until
            || guarantee.valid_until > series.maturity
            || guarantee.backing.rail_id != rail.rail_id()
            || provider
                .guarantee_authority
                .is_none_or(|authority| authority.rail_id != rail.rail_id())
            || self
                .guarantees
                .values()
                .any(|existing| existing.backing == guarantee.backing)
        {
            return Err(AethelError::InvalidGuarantee);
        }
        rail.verify_guarantee_backing(&GuaranteeBackingContext {
            provider,
            guarantee: &guarantee,
            series,
            stream: &stream.state,
            now,
        })
        .map_err(|error| AethelError::Rail(error.to_string()))?;
        if let Some(decision_id) = guarantee.credit_decision_id {
            let decision = self.decision(&decision_id)?;
            if !same_request_state(
                decision.request_id,
                decision.series_id,
                decision.stream_state_version,
                decision.stream_state_root,
                guarantee.request_id,
                guarantee.series_id,
                guarantee.stream_state_version,
                guarantee.stream_state_root,
            ) || decision.valid_until < now
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        self.validate_guarantee_subject_binding(&guarantee)?;
        self.ensure_artifact_ids_unused(
            &guarantee.operation_id,
            &guarantee.provider_id,
            &guarantee.nonce,
            &guarantee.guarantee_id,
            &self.guarantees,
        )?;
        self.guarantees
            .insert(id_key(&guarantee.guarantee_id), guarantee.clone());
        self.consume_provider_artifact(
            &guarantee.operation_id,
            &guarantee.provider_id,
            &guarantee.nonce,
        )?;
        Ok(statement)
    }

    /// Atomically binds a guarantee to the same anonymous line as its credit
    /// decision, using a fresh presentation for this exact guarantee.
    pub fn record_confidential_guarantee<Q: QualificationPort, R: SettlementRail>(
        &mut self,
        port: &Q,
        rail: &R,
        issuer_provider_id: Identifier,
        presentation: &Q::Presentation,
        guarantee: GuaranteeCommitment,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let mut next = self.clone();
        let binding = next.verify_subject_presentation(
            port,
            issuer_provider_id,
            presentation,
            ConfidentialArtifact::Guarantee(&guarantee),
            now,
        )?;
        next.bind_or_match_confidential_subject(binding, now)?;
        let statement = next.record_guarantee(rail, guarantee, now)?;
        *self = next;
        Ok(statement)
    }

    /// The guarantor withdraws a guarantee that no issuance has bound. A bound
    /// guarantee covers a live receivable and can only end through a claim.
    /// `witness` must show `rail` released the backing hold.
    pub fn release_guarantee<R: SettlementRail>(
        &mut self,
        rail: &R,
        release: GuaranteeRelease,
        witness: &R::Witness,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = release.statement()?;
        let provider =
            self.active_provider(&release.provider_id, ProviderCapability::Guarantor, now)?;
        provider.verify_new_signature(&statement, &release.signature, now)?;
        if !signed_time_has_arrived(release.released_at, now)
            || !evidence_names_rail(rail, &release.evidence)
        {
            return Err(AethelError::InvalidGuaranteeRelease);
        }
        self.ensure_operation_unused(&release.operation_id)?;
        let guarantee = self.guarantee(&release.guarantee_id)?;
        if guarantee.provider_id != release.provider_id
            || guarantee.status != GuaranteeStatus::Available
            || guarantee.bound_issuance_id.is_some()
            || guarantee.backing.rail_id != rail.rail_id()
        {
            return Err(AethelError::GuaranteeUnavailable);
        }
        let key = id_key(&release.guarantee_id);
        if self.guarantee_releases.contains_key(&key) {
            return Err(AethelError::Replay);
        }
        let series = self.series(&guarantee.series_id)?;
        let stream = self.stream(&series.stream_id)?;
        rail.verify_release(
            &ReleaseContext {
                release: &release,
                guarantee,
                series,
                stream: &stream.state,
                now,
            },
            witness,
        )
        .map_err(|error| AethelError::Rail(error.to_string()))?;
        self.guarantees
            .get_mut(&key)
            .ok_or(AethelError::UnknownGuarantee)?
            .status = GuaranteeStatus::Released;
        self.guarantee_releases.insert(key, release.clone());
        self.consume_operation(&release.operation_id)?;
        Ok(statement)
    }

    /// Records a liquidity provider's quote after `rail` has verified that the
    /// reservation it names is live and holds the committed advance.
    pub fn record_funding_quote<R: SettlementRail>(
        &mut self,
        rail: &R,
        quote: FundingQuote,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = quote.statement()?;
        let provider = self.active_provider(
            &quote.provider_id,
            ProviderCapability::LiquidityProvider,
            now,
        )?;
        provider.verify_new_signature(&statement, &quote.signature, now)?;
        let stream = self.ensure_series_state(
            &quote.series_id,
            quote.stream_state_version,
            quote.stream_state_root,
            now,
        )?;
        let series = self.series(&quote.series_id)?;
        if quote.backing.rail_id != rail.rail_id()
            || quote.backing.asset_id != stream.state.settlement_asset_id
            || quote.valid_until < now
            || quote.valid_until > provider.valid_until
            || quote.valid_until > series.maturity
            || self
                .funding_quotes
                .values()
                .any(|existing| existing.backing == quote.backing)
        {
            return Err(AethelError::InvalidFundingQuote);
        }
        rail.verify_funding_backing(&FundingBackingContext {
            provider,
            quote: &quote,
            series,
            stream: &stream.state,
            now,
        })
        .map_err(|error| AethelError::Rail(error.to_string()))?;
        if let Some(decision_id) = quote.credit_decision_id {
            let decision = self.decision(&decision_id)?;
            if !same_request_state(
                decision.request_id,
                decision.series_id,
                decision.stream_state_version,
                decision.stream_state_root,
                quote.request_id,
                quote.series_id,
                quote.stream_state_version,
                quote.stream_state_root,
            ) || decision.valid_until < now
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        if let Some(guarantee_id) = quote.guarantee_id {
            let guarantee = self.guarantee(&guarantee_id)?;
            if !same_request_state(
                guarantee.request_id,
                guarantee.series_id,
                guarantee.stream_state_version,
                guarantee.stream_state_root,
                quote.request_id,
                quote.series_id,
                quote.stream_state_version,
                quote.stream_state_root,
            ) || guarantee.status != GuaranteeStatus::Available
                || guarantee.valid_until < now
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        self.ensure_artifact_ids_unused(
            &quote.operation_id,
            &quote.provider_id,
            &quote.nonce,
            &quote.quote_id,
            &self.funding_quotes,
        )?;
        self.funding_quotes
            .insert(id_key(&quote.quote_id), quote.clone());
        self.consume_provider_artifact(&quote.operation_id, &quote.provider_id, &quote.nonce)?;
        Ok(statement)
    }

    /// Issues one receivable unit. `witness` must be `rail`'s settlement of
    /// exactly this issuance against the book as it stands; the book moves
    /// only after the rail has said so.
    pub fn issue_receivable<R: SettlementRail>(
        &mut self,
        rail: &R,
        issuance: ReceivableIssuance,
        witness: &R::Witness,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = issuance.statement()?;
        if !signed_time_has_arrived(issuance.issued_at, now)
            || !evidence_names_rail(rail, &issuance.evidence)
        {
            return Err(AethelError::InvalidIssuance);
        }
        self.ensure_operation_unused(&issuance.operation_id)?;
        if self.issuances.contains_key(&id_key(&issuance.issuance_id))
            || self
                .issuances
                .values()
                .any(|existing| existing.receivable_reference == issuance.receivable_reference)
            || self
                .used_allocation_nullifiers
                .contains(&id_key(&issuance.allocation_nullifier))
        {
            return Err(AethelError::DuplicateIssuance);
        }
        let series = self.series(&issuance.series_id)?.clone();
        if series.status != ReceivableStatus::Active || now > series.maturity {
            return Err(AethelError::SeriesUnavailable);
        }
        let stream_key = id_key(&series.stream_id);
        let stream = self
            .streams
            .get(&stream_key)
            .ok_or(AethelError::UnknownStream)?;
        if stream.state.version != issuance.before_stream_state_version
            || stream.state.root()? != issuance.before_stream_state_root
        {
            return Err(AethelError::StaleStreamState);
        }
        self.validate_issuance_artifacts(&issuance, &series, now)?;
        let next_state = stream
            .state
            .valid_issuance_successor(issuance.after_pledged_commitment)?;
        let credit = issuance
            .credit_decision_id
            .map(|id| self.decision(&id))
            .transpose()?;
        let guarantee = issuance
            .guarantee_id
            .map(|id| self.guarantee(&id))
            .transpose()?;
        let funding = issuance
            .funding_quote_id
            .map(|id| self.funding_quote(&id))
            .transpose()?;
        rail.verify_issuance(
            &IssuanceContext {
                issuance: &issuance,
                series: &series,
                stream: &stream.state,
                after_stream: &next_state,
                credit,
                guarantee,
                funding,
                subject: self.confidential_subject(&issuance.request_id),
                before_book_root: self.root()?,
                now,
            },
            witness,
        )
        .map_err(|error| AethelError::Rail(error.to_string()))?;
        self.streams
            .get_mut(&stream_key)
            .ok_or(AethelError::UnknownStream)?
            .state = next_state;
        if let Some(guarantee_id) = issuance.guarantee_id {
            let guarantee = self
                .guarantees
                .get_mut(&id_key(&guarantee_id))
                .ok_or(AethelError::UnknownGuarantee)?;
            guarantee.status = GuaranteeStatus::Bound;
            guarantee.bound_issuance_id = Some(issuance.issuance_id);
        }
        if let Some(quote_id) = issuance.funding_quote_id {
            self.funding_quotes
                .get_mut(&id_key(&quote_id))
                .ok_or(AethelError::UnknownFundingQuote)?
                .bound_issuance_id = Some(issuance.issuance_id);
        }
        self.used_allocation_nullifiers
            .insert(id_key(&issuance.allocation_nullifier));
        self.issuances
            .insert(id_key(&issuance.issuance_id), issuance.clone());
        self.consume_operation(&issuance.operation_id)?;
        Ok(statement)
    }

    pub fn record_default(
        &mut self,
        attestation: DefaultAttestation,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = attestation.statement()?;
        let provider =
            self.active_provider(&attestation.provider_id, ProviderCapability::Servicer, now)?;
        provider.verify_new_signature(&statement, &attestation.signature, now)?;
        let stream = self.stream(&attestation.stream_id)?;
        if stream.state.version != attestation.stream_state_version
            || stream.state.root()? != attestation.stream_state_root
            || stream.state.status != crate::StreamStatus::Defaulted
            || !signed_time_has_arrived(attestation.observed_at, now)
        {
            return Err(AethelError::InvalidDefaultAttestation);
        }
        self.ensure_artifact_ids_unused(
            &attestation.operation_id,
            &attestation.provider_id,
            &attestation.attestation_id,
            &attestation.attestation_id,
            &self.default_attestations,
        )?;
        self.default_attestations
            .insert(id_key(&attestation.attestation_id), attestation.clone());
        self.consume_provider_artifact(
            &attestation.operation_id,
            &attestation.provider_id,
            &attestation.attestation_id,
        )?;
        Ok(statement)
    }

    /// Consumes a bound guarantee against an attested default. `witness` must
    /// be `rail`'s settlement that consumed the backing hold for this issuance
    /// and paid the recovery recipient.
    pub fn claim_guarantee<R: SettlementRail>(
        &mut self,
        rail: &R,
        claim: GuaranteeClaim,
        witness: &R::Witness,
        now: u64,
    ) -> Result<[u8; 32], AethelError> {
        let statement = claim.statement()?;
        if !signed_time_has_arrived(claim.claimed_at, now)
            || !evidence_names_rail(rail, &claim.evidence)
            || self.guarantee_claims.contains_key(&id_key(&claim.claim_id))
        {
            return Err(AethelError::InvalidGuaranteeClaim);
        }
        self.ensure_operation_unused(&claim.operation_id)?;
        let guarantee = self.guarantee(&claim.guarantee_id)?;
        if guarantee.status != GuaranteeStatus::Bound
            || guarantee.bound_issuance_id != Some(claim.issuance_id)
            || guarantee.valid_until < now
            || guarantee.backing.rail_id != rail.rail_id()
        {
            return Err(AethelError::GuaranteeUnavailable);
        }
        let issuance = self
            .issuances
            .get(&id_key(&claim.issuance_id))
            .ok_or(AethelError::UnknownIssuance)?;
        let series = self.series(&issuance.series_id)?;
        // Enforce guarantee loss_layer seniority (FirstLoss -> PariPassu -> Excess)
        // among active (unexpired), Bound guarantees bound to the same issuance
        // or sharing the same series when still unexpired at `now`.
        let target_rank = crate::waterfall::loss_layer_rank(guarantee.loss_layer);
        if self.guarantees.values().any(|other| {
            other.guarantee_id != guarantee.guarantee_id
                && other.series_id == guarantee.series_id
                && other.status == GuaranteeStatus::Bound
                && other.valid_until >= now
                && crate::waterfall::loss_layer_rank(other.loss_layer) < target_rank
        }) {
            return Err(AethelError::SeniorityViolation);
        }
        let default = self
            .default_attestations
            .get(&id_key(&claim.default_attestation_id))
            .ok_or(AethelError::UnknownDefaultAttestation)?;
        if default.stream_id != series.stream_id {
            return Err(AethelError::MismatchedArtifact);
        }
        let stream = self.stream(&series.stream_id)?;
        if stream.state.status != crate::StreamStatus::Defaulted
            || default.stream_state_version != stream.state.version
            || default.stream_state_root != stream.state.root()?
            || default.observed_at > claim.claimed_at
        {
            return Err(AethelError::InvalidDefaultAttestation);
        }
        let credit = issuance
            .credit_decision_id
            .map(|id| self.decision(&id))
            .transpose()?;
        rail.verify_claim(
            &ClaimContext {
                claim: &claim,
                guarantee,
                issuance,
                series,
                stream: &stream.state,
                credit,
                before_book_root: self.root()?,
                now,
            },
            witness,
        )
        .map_err(|error| AethelError::Rail(error.to_string()))?;
        self.guarantees
            .get_mut(&id_key(&claim.guarantee_id))
            .ok_or(AethelError::UnknownGuarantee)?
            .status = GuaranteeStatus::Claimed;
        self.guarantee_claims
            .insert(id_key(&claim.claim_id), claim.clone());
        self.consume_operation(&claim.operation_id)?;
        Ok(statement)
    }
}
