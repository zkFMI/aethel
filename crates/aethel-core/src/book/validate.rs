use super::*;

impl AethelBook {
    pub fn validate(&self) -> Result<(), AethelError> {
        for (key, provider) in &self.providers {
            provider.validate()?;
            if key != &id_key(&provider.provider_id) {
                return Err(AethelError::InvalidState);
            }
        }
        for (key, stream) in &self.streams {
            stream.state.validate()?;
            let provider = self.provider(&stream.attestor_provider_id)?;
            if key != &id_key(&stream.state.stream_id)
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::StreamAttestor)
            {
                return Err(AethelError::InvalidState);
            }
        }
        let mut series_assets = BTreeSet::new();
        for (key, series) in &self.series {
            series.validate_initial()?;
            if key != &id_key(&series.series_id)
                || !self.streams.contains_key(&id_key(&series.stream_id))
                || !series_assets.insert(series.receivable_asset_id)
            {
                return Err(AethelError::InvalidState);
            }
        }
        let mut subject_nullifiers = BTreeSet::new();
        for (key, binding) in &self.confidential_subjects {
            if !binding.is_well_formed() {
                return Err(AethelError::InvalidConfidentialSubject);
            }
            let issuer = self.provider(&binding.issuer_provider_id)?;
            if key != &id_key(&binding.request_id)
                || !issuer
                    .capabilities
                    .contains(&ProviderCapability::CredentialIssuer)
                || !subject_nullifiers.insert(id_key(&binding.subject_nullifier))
                || (!self
                    .credit_decisions
                    .values()
                    .any(|decision| decision.request_id == binding.request_id)
                    && !self
                        .guarantees
                        .values()
                        .any(|guarantee| guarantee.request_id == binding.request_id))
            {
                return Err(AethelError::InvalidState);
            }
        }
        if subject_nullifiers != self.used_subject_nullifiers {
            return Err(AethelError::InvalidState);
        }
        for (key, decision) in &self.credit_decisions {
            let statement = decision.statement()?;
            let provider = self.provider(&decision.provider_id)?;
            provider.verify_recorded_signature(&statement, &decision.signature)?;
            if key != &id_key(&decision.decision_id)
                || !self.series.contains_key(&id_key(&decision.series_id))
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::CreditAssessor)
            {
                return Err(AethelError::InvalidState);
            }
            self.validate_credit_subject_binding(decision)?;
        }
        for (key, guarantee) in &self.guarantees {
            let mut initial = guarantee.clone();
            initial.status = GuaranteeStatus::Available;
            initial.bound_issuance_id = None;
            let statement = initial.statement()?;
            let provider = self.provider(&guarantee.provider_id)?;
            provider.verify_recorded_signature(&statement, &guarantee.signature)?;
            let released = self.guarantee_releases.contains_key(key);
            if key != &id_key(&guarantee.guarantee_id)
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::Guarantor)
                || !self.series.contains_key(&id_key(&guarantee.series_id))
                || (matches!(
                    guarantee.status,
                    GuaranteeStatus::Available | GuaranteeStatus::Released
                ) && guarantee.bound_issuance_id.is_some())
                || (matches!(
                    guarantee.status,
                    GuaranteeStatus::Bound | GuaranteeStatus::Claimed
                ) && guarantee.bound_issuance_id.is_none())
                || released != (guarantee.status == GuaranteeStatus::Released)
            {
                return Err(AethelError::InvalidState);
            }
            if let Some(decision_id) = guarantee.credit_decision_id {
                let decision = self
                    .credit_decisions
                    .get(&id_key(&decision_id))
                    .ok_or(AethelError::InvalidState)?;
                if !same_request_state(
                    decision.request_id,
                    decision.series_id,
                    decision.stream_state_version,
                    decision.stream_state_root,
                    guarantee.request_id,
                    guarantee.series_id,
                    guarantee.stream_state_version,
                    guarantee.stream_state_root,
                ) {
                    return Err(AethelError::InvalidState);
                }
            }
            self.validate_guarantee_subject_binding(guarantee)?;
        }
        for (key, quote) in &self.funding_quotes {
            let mut initial = quote.clone();
            initial.bound_issuance_id = None;
            let statement = initial.statement()?;
            let provider = self.provider(&quote.provider_id)?;
            provider.verify_recorded_signature(&statement, &quote.signature)?;
            if key != &id_key(&quote.quote_id)
                || !self.series.contains_key(&id_key(&quote.series_id))
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::LiquidityProvider)
            {
                return Err(AethelError::InvalidState);
            }
            if let Some(decision_id) = quote.credit_decision_id {
                let decision = self
                    .credit_decisions
                    .get(&id_key(&decision_id))
                    .ok_or(AethelError::InvalidState)?;
                if !same_request_state(
                    decision.request_id,
                    decision.series_id,
                    decision.stream_state_version,
                    decision.stream_state_root,
                    quote.request_id,
                    quote.series_id,
                    quote.stream_state_version,
                    quote.stream_state_root,
                ) {
                    return Err(AethelError::InvalidState);
                }
            }
            if let Some(guarantee_id) = quote.guarantee_id {
                let guarantee = self
                    .guarantees
                    .get(&id_key(&guarantee_id))
                    .ok_or(AethelError::InvalidState)?;
                if !same_request_state(
                    guarantee.request_id,
                    guarantee.series_id,
                    guarantee.stream_state_version,
                    guarantee.stream_state_root,
                    quote.request_id,
                    quote.series_id,
                    quote.stream_state_version,
                    quote.stream_state_root,
                ) {
                    return Err(AethelError::InvalidState);
                }
            }
        }
        let mut notes = BTreeSet::new();
        let mut allocation_nullifiers = BTreeSet::new();
        for (key, issuance) in &self.issuances {
            issuance.statement()?;
            if key != &id_key(&issuance.issuance_id)
                || !self.series.contains_key(&id_key(&issuance.series_id))
                || !notes.insert(issuance.receivable_reference)
                || !allocation_nullifiers.insert(id_key(&issuance.allocation_nullifier))
            {
                return Err(AethelError::InvalidState);
            }
            let series = self
                .series
                .get(&id_key(&issuance.series_id))
                .ok_or(AethelError::InvalidState)?;
            if (series.policy.requires_credit_decision && issuance.credit_decision_id.is_none())
                || (series.policy.requires_guarantee && issuance.guarantee_id.is_none())
                || (series.policy.requires_funding_reservation
                    && issuance.funding_quote_id.is_none())
            {
                return Err(AethelError::InvalidState);
            }
            if let Some(decision_id) = issuance.credit_decision_id {
                let decision = self
                    .credit_decisions
                    .get(&id_key(&decision_id))
                    .ok_or(AethelError::InvalidState)?;
                if !same_request_state(
                    decision.request_id,
                    decision.series_id,
                    decision.stream_state_version,
                    decision.stream_state_root,
                    issuance.request_id,
                    issuance.series_id,
                    issuance.before_stream_state_version,
                    issuance.before_stream_state_root,
                ) {
                    return Err(AethelError::InvalidState);
                }
            }
            if let Some(guarantee_id) = issuance.guarantee_id {
                let guarantee = self
                    .guarantees
                    .get(&id_key(&guarantee_id))
                    .ok_or(AethelError::InvalidState)?;
                if guarantee.bound_issuance_id != Some(issuance.issuance_id)
                    || !matches!(
                        guarantee.status,
                        GuaranteeStatus::Bound | GuaranteeStatus::Claimed
                    )
                    || !same_request_state(
                        guarantee.request_id,
                        guarantee.series_id,
                        guarantee.stream_state_version,
                        guarantee.stream_state_root,
                        issuance.request_id,
                        issuance.series_id,
                        issuance.before_stream_state_version,
                        issuance.before_stream_state_root,
                    )
                    || guarantee.credit_decision_id != issuance.credit_decision_id
                {
                    return Err(AethelError::InvalidState);
                }
            }
            if let Some(quote_id) = issuance.funding_quote_id {
                let quote = self
                    .funding_quotes
                    .get(&id_key(&quote_id))
                    .ok_or(AethelError::InvalidState)?;
                if quote.bound_issuance_id != Some(issuance.issuance_id)
                    || !same_request_state(
                        quote.request_id,
                        quote.series_id,
                        quote.stream_state_version,
                        quote.stream_state_root,
                        issuance.request_id,
                        issuance.series_id,
                        issuance.before_stream_state_version,
                        issuance.before_stream_state_root,
                    )
                    || quote.credit_decision_id != issuance.credit_decision_id
                    || quote.guarantee_id != issuance.guarantee_id
                {
                    return Err(AethelError::InvalidState);
                }
            }
        }
        if allocation_nullifiers != self.used_allocation_nullifiers {
            return Err(AethelError::InvalidState);
        }
        for (key, release) in &self.guarantee_releases {
            let statement = release.statement()?;
            let provider = self.provider(&release.provider_id)?;
            provider.verify_recorded_signature(&statement, &release.signature)?;
            let guarantee = self.guarantees.get(key).ok_or(AethelError::InvalidState)?;
            if key != &id_key(&release.guarantee_id)
                || guarantee.provider_id != release.provider_id
                || guarantee.status != GuaranteeStatus::Released
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::Guarantor)
            {
                return Err(AethelError::InvalidState);
            }
        }
        for (key, default) in &self.default_attestations {
            let statement = default.statement()?;
            let provider = self.provider(&default.provider_id)?;
            provider.verify_recorded_signature(&statement, &default.signature)?;
            if key != &id_key(&default.attestation_id)
                || !provider
                    .capabilities
                    .contains(&ProviderCapability::Servicer)
            {
                return Err(AethelError::InvalidState);
            }
        }
        for (key, claim) in &self.guarantee_claims {
            claim.statement()?;
            if key != &id_key(&claim.claim_id)
                || !self.guarantees.contains_key(&id_key(&claim.guarantee_id))
                || !self.issuances.contains_key(&id_key(&claim.issuance_id))
                || !self
                    .default_attestations
                    .contains_key(&id_key(&claim.default_attestation_id))
            {
                return Err(AethelError::InvalidState);
            }
            let guarantee = self
                .guarantees
                .get(&id_key(&claim.guarantee_id))
                .ok_or(AethelError::InvalidState)?;
            let issuance = self
                .issuances
                .get(&id_key(&claim.issuance_id))
                .ok_or(AethelError::InvalidState)?;
            let series = self
                .series
                .get(&id_key(&issuance.series_id))
                .ok_or(AethelError::InvalidState)?;
            let default = self
                .default_attestations
                .get(&id_key(&claim.default_attestation_id))
                .ok_or(AethelError::InvalidState)?;
            if guarantee.status != GuaranteeStatus::Claimed
                || guarantee.bound_issuance_id != Some(claim.issuance_id)
                || default.stream_id != series.stream_id
            {
                return Err(AethelError::InvalidState);
            }
        }
        if self
            .used_operations
            .iter()
            .chain(&self.used_allocation_nullifiers)
            .chain(&self.used_subject_nullifiers)
            .chain(&self.used_presentations)
            .any(|key| !valid_hex_id(key))
            || self.used_provider_nonces.iter().any(|key| {
                key.split_once(':')
                    .is_none_or(|(provider, nonce)| !valid_hex_id(provider) || !valid_hex_id(nonce))
            })
        {
            return Err(AethelError::InvalidState);
        }
        Ok(())
    }

    /// Hands the presentation to the qualification port. Aethel contributes
    /// only the series policy, the vouching provider and the exact artifact;
    /// every credential, key-epoch, revocation, qualification and proof check
    /// is the port's. The book then checks that what came back is what it
    /// asked for, and that the transcript is new.
    pub(super) fn verify_subject_presentation<Q: QualificationPort>(
        &mut self,
        port: &Q,
        issuer_provider_id: Identifier,
        presentation: &Q::Presentation,
        artifact: ConfidentialArtifact<'_>,
        now: u64,
    ) -> Result<ConfidentialSubjectBinding, AethelError> {
        let series = self.series(&artifact.series_id())?.clone();
        self.active_provider(
            &issuer_provider_id,
            ProviderCapability::CredentialIssuer,
            now,
        )?;
        let request = artifact.qualification_request(&series, issuer_provider_id)?;
        let binding = port
            .verify(&request, presentation, now)
            .map_err(|error| AethelError::Qualification(error.to_string()))?;
        if !binding.is_well_formed()
            || binding.request_id != request.request_id
            || binding.issuer_provider_id != issuer_provider_id
            || binding.subject_kind != series.policy.subject_kind
            || binding.policy_digest != series.policy.eligibility_policy_digest
            || series
                .policy
                .accepted_issuer_namespace_digest
                .is_some_and(|namespace| namespace != binding.issuer_namespace_digest)
        {
            return Err(AethelError::InvalidConfidentialSubject);
        }
        if binding.valid_until < artifact.valid_until() {
            return Err(AethelError::MismatchedConfidentialSubject);
        }
        // One presentation per line and artifact: a re-randomized transcript
        // of the same credential for the same artifact is a replay.
        let use_key = digest(
            PRESENTATION_USE_DOMAIN,
            &(
                binding.subject_nullifier,
                request.artifact_digest,
                request.challenge_nonce,
            ),
        )?;
        if !self.used_presentations.insert(id_key(&use_key)) {
            return Err(AethelError::Replay);
        }
        Ok(binding)
    }

    pub(super) fn bind_or_match_confidential_subject(
        &mut self,
        binding: ConfidentialSubjectBinding,
        now: u64,
    ) -> Result<(), AethelError> {
        if !binding.is_well_formed() {
            return Err(AethelError::InvalidConfidentialSubject);
        }
        if binding.valid_until < now {
            return Err(AethelError::OutsideValidityWindow);
        }
        self.active_provider(
            &binding.issuer_provider_id,
            ProviderCapability::CredentialIssuer,
            now,
        )?;
        let request_key = id_key(&binding.request_id);
        if let Some(existing) = self.confidential_subjects.get(&request_key) {
            return if existing.same_subject_line(&binding) {
                Ok(())
            } else {
                Err(AethelError::MismatchedConfidentialSubject)
            };
        }
        let nullifier_key = id_key(&binding.subject_nullifier);
        if self.used_subject_nullifiers.contains(&nullifier_key) {
            return Err(AethelError::Replay);
        }
        self.used_subject_nullifiers.insert(nullifier_key);
        self.confidential_subjects.insert(request_key, binding);
        Ok(())
    }

    pub(super) fn validate_credit_subject_binding(
        &self,
        decision: &CreditDecision,
    ) -> Result<(), AethelError> {
        let series = self.series(&decision.series_id)?;
        let binding = self.confidential_subject(&decision.request_id);
        if series.policy.requires_confidential_subject && binding.is_none() {
            return Err(AethelError::MissingConfidentialSubject);
        }
        if let Some(binding) = binding {
            if binding.policy_digest != series.policy.eligibility_policy_digest
                || binding.valid_until < decision.valid_until
            {
                return Err(AethelError::MismatchedConfidentialSubject);
            }
        }
        Ok(())
    }

    pub(super) fn validate_guarantee_subject_binding(
        &self,
        guarantee: &GuaranteeCommitment,
    ) -> Result<(), AethelError> {
        let series = self.series(&guarantee.series_id)?;
        let binding = self.confidential_subject(&guarantee.request_id);
        if series.policy.requires_confidential_subject && binding.is_none() {
            return Err(AethelError::MissingConfidentialSubject);
        }
        if let Some(binding) = binding {
            if binding.policy_digest != series.policy.eligibility_policy_digest
                || binding.valid_until < guarantee.valid_until
            {
                return Err(AethelError::MismatchedConfidentialSubject);
            }
        }
        Ok(())
    }

    pub(super) fn series(&self, series_id: &Identifier) -> Result<&ReceivableSeries, AethelError> {
        self.series
            .get(&id_key(series_id))
            .ok_or(AethelError::UnknownSeries)
    }

    pub(super) fn decision(
        &self,
        decision_id: &Identifier,
    ) -> Result<&CreditDecision, AethelError> {
        self.credit_decisions
            .get(&id_key(decision_id))
            .ok_or(AethelError::UnknownCreditDecision)
    }

    pub(super) fn guarantee(
        &self,
        guarantee_id: &Identifier,
    ) -> Result<&GuaranteeCommitment, AethelError> {
        self.guarantees
            .get(&id_key(guarantee_id))
            .ok_or(AethelError::UnknownGuarantee)
    }

    pub(super) fn funding_quote(
        &self,
        quote_id: &Identifier,
    ) -> Result<&FundingQuote, AethelError> {
        self.funding_quotes
            .get(&id_key(quote_id))
            .ok_or(AethelError::UnknownFundingQuote)
    }

    pub(super) fn active_provider(
        &self,
        provider_id: &Identifier,
        capability: ProviderCapability,
        now: u64,
    ) -> Result<&ProviderDefinition, AethelError> {
        let provider = self.provider(provider_id)?;
        if !provider.has(capability, now) {
            return Err(AethelError::MissingProviderCapability);
        }
        Ok(provider)
    }

    pub(super) fn ensure_series_state(
        &self,
        series_id: &Identifier,
        version: u64,
        root: [u8; 32],
        now: u64,
    ) -> Result<&RegisteredStream, AethelError> {
        let series = self.series(series_id)?;
        if series.status != ReceivableStatus::Active
            || now < series.valid_from
            || now > series.maturity
        {
            return Err(AethelError::SeriesUnavailable);
        }
        let stream = self.stream(&series.stream_id)?;
        if stream.state.version != version || stream.state.root()? != root {
            return Err(AethelError::StaleStreamState);
        }
        Ok(stream)
    }

    pub(super) fn validate_issuance_artifacts(
        &self,
        issuance: &ReceivableIssuance,
        series: &ReceivableSeries,
        now: u64,
    ) -> Result<(), AethelError> {
        if (series.policy.requires_credit_decision && issuance.credit_decision_id.is_none())
            || (series.policy.requires_guarantee && issuance.guarantee_id.is_none())
            || (series.policy.requires_funding_reservation && issuance.funding_quote_id.is_none())
        {
            return Err(AethelError::MissingRequiredArtifact);
        }
        if let Some(decision_id) = issuance.credit_decision_id {
            let decision = self.decision(&decision_id)?;
            if !same_request_state(
                decision.request_id,
                decision.series_id,
                decision.stream_state_version,
                decision.stream_state_root,
                issuance.request_id,
                issuance.series_id,
                issuance.before_stream_state_version,
                issuance.before_stream_state_root,
            ) || decision.valid_until < now
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        if let Some(guarantee_id) = issuance.guarantee_id {
            let guarantee = self.guarantee(&guarantee_id)?;
            if !same_request_state(
                guarantee.request_id,
                guarantee.series_id,
                guarantee.stream_state_version,
                guarantee.stream_state_root,
                issuance.request_id,
                issuance.series_id,
                issuance.before_stream_state_version,
                issuance.before_stream_state_root,
            ) || guarantee.status != GuaranteeStatus::Available
                || guarantee.valid_until < now
                || guarantee.credit_decision_id != issuance.credit_decision_id
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        if let Some(quote_id) = issuance.funding_quote_id {
            let quote = self
                .funding_quotes
                .get(&id_key(&quote_id))
                .ok_or(AethelError::UnknownFundingQuote)?;
            if !same_request_state(
                quote.request_id,
                quote.series_id,
                quote.stream_state_version,
                quote.stream_state_root,
                issuance.request_id,
                issuance.series_id,
                issuance.before_stream_state_version,
                issuance.before_stream_state_root,
            ) || quote.bound_issuance_id.is_some()
                || quote.valid_until < now
                || quote.credit_decision_id != issuance.credit_decision_id
                || quote.guarantee_id != issuance.guarantee_id
            {
                return Err(AethelError::MismatchedArtifact);
            }
        }
        Ok(())
    }

    pub(super) fn ensure_artifact_ids_unused<T>(
        &self,
        operation_id: &Identifier,
        provider_id: &Identifier,
        nonce: &Identifier,
        artifact_id: &Identifier,
        artifacts: &BTreeMap<String, T>,
    ) -> Result<(), AethelError> {
        self.ensure_operation_unused(operation_id)?;
        if artifacts.contains_key(&id_key(artifact_id))
            || self
                .used_provider_nonces
                .contains(&provider_nonce_key(provider_id, nonce))
        {
            return Err(AethelError::Replay);
        }
        Ok(())
    }

    pub(super) fn ensure_operation_unused(
        &self,
        operation_id: &Identifier,
    ) -> Result<(), AethelError> {
        if *operation_id == ZERO || self.used_operations.contains(&id_key(operation_id)) {
            return Err(AethelError::Replay);
        }
        Ok(())
    }

    pub(super) fn consume_operation(
        &mut self,
        operation_id: &Identifier,
    ) -> Result<(), AethelError> {
        self.ensure_operation_unused(operation_id)?;
        self.used_operations.insert(id_key(operation_id));
        Ok(())
    }

    pub(super) fn consume_provider_artifact(
        &mut self,
        operation_id: &Identifier,
        provider_id: &Identifier,
        nonce: &Identifier,
    ) -> Result<(), AethelError> {
        let nonce_key = provider_nonce_key(provider_id, nonce);
        if self.used_provider_nonces.contains(&nonce_key) {
            return Err(AethelError::Replay);
        }
        self.consume_operation(operation_id)?;
        self.used_provider_nonces.insert(nonce_key);
        Ok(())
    }
}
