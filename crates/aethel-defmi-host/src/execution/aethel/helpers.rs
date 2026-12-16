use super::*;

/// DeCCP consumes the hold for exactly this issuance and default event, with
/// the DeFMI settlement that consumed the guarantee hold as its receipt.
pub(super) fn consume_deccp_guarantee(
    state: &State,
    request: &GuaranteeClaim,
    timestamp: u64,
) -> Result<ClearingBook, String> {
    let guarantee = state
        .aethel
        .guarantees
        .get(&id_key(&request.guarantee_id))
        .ok_or_else(|| "Aethel claim names an unknown guarantee".to_string())?;
    let default = state
        .aethel
        .default_attestations
        .get(&id_key(&request.default_attestation_id))
        .ok_or_else(|| "Aethel claim names an unknown default attestation".to_string())?;
    let hold = state
        .credit_holds
        .get(&id_key(&guarantee.backing.hold_id))
        .ok_or_else(|| "Aethel claim guarantee hold is absent".to_string())?;
    let mut book = clearing_book(state)?.clone();
    let binding = deccp_binding(&book, guarantee)?;
    let facility = book
        .confidential_guarantee_facility(&binding.deccp_facility_id)
        .ok_or_else(|| "DeCCP facility for the guarantee is absent".to_string())?;
    let mut claim = AethelGuaranteeClaim {
        operation_id: request.operation_id,
        issuance_id: request.issuance_id,
        default_event_digest: default.event_digest,
        deccp_expected_sequence: facility.sequence,
        deccp_expected_state_digest: facility.latest_facility_state_digest,
        deccp_after_state_digest: next_facility_state(
            facility.latest_facility_state_digest,
            FacilityTransition::Claim,
            guarantee.backing.hold_id,
            guarantee.coverage_commitment,
            hold.updated_sequence,
        ),
        transition_proof_digest: request.evidence.proof_digest.unwrap_or(ZERO),
        receipt: DefmiSettlementReceipt {
            receipt_digest: request.evidence.settlement_digest,
            context_digest: ZERO,
            finalized_at: timestamp,
        },
    };
    claim.receipt.context_digest = AethelDeCcpAdapter::claim_context(&binding, &claim);
    AethelDeCcpAdapter::claim(
        &mut book,
        &binding,
        claim,
        &VmDefmiPort { state },
        timestamp,
    )
    .map_err(|error| format!("DeCCP refused the guarantee claim: {error}"))?;
    Ok(book)
}

/// The DeCCP reservation an Aethel guarantee asks for. The DeCCP facility is
/// the DeFMI facility (same id), the DeCCP hold is the Aethel guarantee, the
/// beneficiary line is the DeFMI facility's committed beneficiary, and the
/// CAS fields come from the book itself: the VM executes sequentially against
/// `expectedBeforeRoot`, so the DeCCP sequence check is a second lock, not
/// the client's view.
pub(super) fn deccp_offer(
    state: &State,
    book: &ClearingBook,
    guarantee: &GuaranteeCommitment,
) -> Result<AethelGuaranteeOffer, String> {
    let facility = book
        .confidential_guarantee_facility(&guarantee.backing.facility_id)
        .ok_or_else(|| "Aethel guarantee names a facility DeCCP does not clear".to_string())?;
    let hold = state
        .credit_holds
        .get(&id_key(&guarantee.backing.hold_id))
        .ok_or_else(|| "Aethel guarantee names an unknown DeFMI hold".to_string())?;
    Ok(AethelGuaranteeOffer {
        operation_id: guarantee.operation_id,
        guarantee_id: guarantee.guarantee_id,
        request_id: guarantee.request_id,
        provider_id: guarantee.provider_id,
        series_id: guarantee.series_id,
        stream_state_version: guarantee.stream_state_version,
        stream_state_root: guarantee.stream_state_root,
        credit_decision_id: guarantee.credit_decision_id,
        deccp_facility_id: facility.facility_id,
        deccp_expected_sequence: facility.sequence,
        deccp_expected_state_digest: facility.latest_facility_state_digest,
        deccp_after_state_digest: next_facility_state(
            facility.latest_facility_state_digest,
            FacilityTransition::Reserve,
            guarantee.backing.hold_id,
            guarantee.coverage_commitment,
            hold.created_sequence,
        ),
        deccp_hold_id: guarantee.guarantee_id,
        defmi_facility_id: guarantee.backing.facility_id,
        defmi_hold_id: guarantee.backing.hold_id,
        coverage_commitment: guarantee.coverage_commitment,
        beneficiary_subject_line_id: facility.beneficiary_subject_line_id,
        loss_layer: deccp_loss_layer(guarantee.loss_layer),
        guarantee_terms_digest: guarantee.guarantee_terms_digest,
        claim_policy_digest: guarantee.claim_policy_digest,
        relation_proof_digest: guarantee.proof_digest.unwrap_or(ZERO),
        valid_until: guarantee.valid_until,
        nonce: guarantee.nonce,
    })
}

/// The DeCCP binding for a recorded guarantee, rebuilt from the guarantee
/// itself and the hold DeCCP keeps under the guarantee id.
pub(super) fn deccp_binding(
    book: &ClearingBook,
    guarantee: &GuaranteeCommitment,
) -> Result<AethelGuaranteeBinding, String> {
    let hold = book
        .confidential_guarantee_hold(&guarantee.guarantee_id)
        .ok_or_else(|| "DeCCP holds no reservation for the Aethel guarantee".to_string())?;
    if hold.defmi_hold_id != guarantee.backing.hold_id
        || hold.coverage_commitment != guarantee.coverage_commitment
        || hold.facility_id != guarantee.backing.facility_id
    {
        return Err("DeCCP reservation and Aethel guarantee describe different holds".into());
    }
    Ok(AethelGuaranteeBinding {
        guarantee_id: guarantee.guarantee_id,
        request_id: guarantee.request_id,
        provider_id: guarantee.provider_id,
        series_id: guarantee.series_id,
        stream_state_version: guarantee.stream_state_version,
        stream_state_root: guarantee.stream_state_root,
        credit_decision_id: guarantee.credit_decision_id,
        deccp_facility_id: hold.facility_id,
        deccp_hold_id: hold.hold_id,
        defmi_facility_id: guarantee.backing.facility_id,
        defmi_hold_id: guarantee.backing.hold_id,
        coverage_commitment: guarantee.coverage_commitment,
        loss_layer: deccp_loss_layer(guarantee.loss_layer),
        guarantee_terms_digest: guarantee.guarantee_terms_digest,
        claim_policy_digest: guarantee.claim_policy_digest,
        relation_proof_digest: guarantee.proof_digest.unwrap_or(ZERO),
        valid_until: guarantee.valid_until,
        nonce: guarantee.nonce,
    })
}

pub(super) fn deccp_loss_layer(layer: LossLayer) -> AethelLossLayer {
    match layer {
        LossLayer::FirstLoss => AethelLossLayer::FirstLoss,
        LossLayer::PariPassu => AethelLossLayer::PariPassu,
        LossLayer::Excess => AethelLossLayer::Excess,
    }
}

pub(super) fn validate_provider_identity(
    state: &State,
    request: &RegisterProvider,
) -> Result<(), String> {
    let provider = &request.provider;
    let participant = require_active_participant(state, provider.participant_id)?;
    if provider.valid_from < participant.valid_from
        || provider.valid_until > participant.valid_until
        || participant.keys.quote.public_key != provider.public_key
        || provider.artifact_key.pq_public_key()
            != Some(participant.keys.quote.pq_public_key.as_slice())
    {
        return Err(
            "Aethel provider is outside its participant identity or quote-key epoch".into(),
        );
    }
    for capability in &provider.capabilities {
        let role = match capability {
            ProviderCapability::StreamAttestor => ParticipantRole::StreamAttestor,
            ProviderCapability::CredentialIssuer => ParticipantRole::CredentialIssuer,
            ProviderCapability::CreditAssessor => ParticipantRole::CreditAssessor,
            ProviderCapability::Guarantor => ParticipantRole::Guarantor,
            ProviderCapability::LiquidityProvider => ParticipantRole::LiquidityProvider,
            ProviderCapability::Servicer => ParticipantRole::Servicer,
        };
        if !participant.roles.contains(&role) {
            return Err(
                "Aethel provider capability is absent from its verified participant role".into(),
            );
        }
    }
    if let Some(authority) = provider.guarantee_authority {
        if authority.rail_id != defmi_rail_id() {
            return Err("Aethel guarantee provider names a rail other than DeFMI".into());
        }
        let guarantor = state
            .guarantors
            .get(&id_key(&authority.authority_id))
            .ok_or_else(|| "Aethel guarantee provider has no DeFMI guarantor".to_string())?;
        if !guarantor.active
            || guarantor.public_key != provider.public_key
            || provider.artifact_key.pq_public_key() != Some(guarantor.pq_public_key.as_slice())
        {
            return Err("Aethel guarantee provider and DeFMI guarantor identity differ".into());
        }
    }
    Ok(())
}

/// The provider behind a signature on new work. Its registry entry must
/// still be the quote-key epoch of an active DeFMI participant: a key the
/// participant has rotated away from, or a suspended participant's key,
/// authorizes nothing, whichever command carries the signature.
pub(crate) fn current_provider(
    state: &State,
    provider_id: [u8; 32],
    timestamp: u64,
) -> Result<&ProviderDefinition, String> {
    let provider = state
        .aethel
        .provider(&provider_id)
        .map_err(|error| error.to_string())?;
    let participant = require_active_participant(state, provider.participant_id)?;
    if timestamp < participant.valid_from
        || timestamp > participant.valid_until
        || participant.keys.quote.public_key != provider.public_key
        || provider.artifact_key.pq_public_key()
            != Some(participant.keys.quote.pq_public_key.as_slice())
    {
        return Err("Aethel provider no longer matches its active participant key epoch".into());
    }
    Ok(provider)
}

pub(in crate::execution) fn validate_provider_runtime(
    state: &State,
    provider_id: [u8; 32],
    capability: ProviderCapability,
    timestamp: u64,
) -> Result<(), String> {
    let provider = state
        .aethel
        .provider(&provider_id)
        .map_err(|error| error.to_string())?;
    if !provider.has(capability, timestamp) {
        return Err("Aethel provider capability is inactive at execution time".into());
    }
    current_provider(state, provider_id, timestamp)?;
    if capability == ProviderCapability::Guarantor {
        let authority = provider
            .guarantee_authority
            .ok_or_else(|| "guarantee provider has no DeFMI guarantor identity".to_string())?;
        if authority.rail_id != defmi_rail_id() {
            return Err("Aethel guarantee provider names a rail other than DeFMI".into());
        }
        let guarantor = state
            .guarantors
            .get(&id_key(&authority.authority_id))
            .ok_or_else(|| "Aethel guarantee provider has no DeFMI guarantor".to_string())?;
        // The DeFMI guarantor record is bound to the key the provider was
        // registered with; Aethel key rotation does not re-bind it.
        let registration_artifact_key = provider
            .retired_keys
            .first()
            .map_or(&provider.artifact_key, |retired| &retired.artifact_key);
        if !guarantor.active
            || guarantor.public_key != provider.registration_key()
            || registration_artifact_key.pq_public_key() != Some(guarantor.pq_public_key.as_slice())
        {
            return Err("Aethel guarantee provider's DeFMI authority is inactive".into());
        }
    }
    Ok(())
}

pub(super) fn validate_issuance_provider_status(
    state: &State,
    request: &ReceivableIssuance,
    timestamp: u64,
) -> Result<(), String> {
    let series = state
        .aethel
        .series
        .get(&id_key(&request.series_id))
        .ok_or_else(|| "Aethel issuance names an unknown series".to_string())?;
    let stream = state
        .aethel
        .stream(&series.stream_id)
        .map_err(|error| error.to_string())?;
    validate_provider_runtime(
        state,
        stream.attestor_provider_id,
        ProviderCapability::StreamAttestor,
        timestamp,
    )?;
    if let Some(decision_id) = request.credit_decision_id {
        let decision = state
            .aethel
            .credit_decisions
            .get(&id_key(&decision_id))
            .ok_or_else(|| "Aethel issuance names an unknown credit decision".to_string())?;
        validate_provider_runtime(
            state,
            decision.provider_id,
            ProviderCapability::CreditAssessor,
            timestamp,
        )?;
    }
    if let Some(guarantee_id) = request.guarantee_id {
        let guarantee = state
            .aethel
            .guarantees
            .get(&id_key(&guarantee_id))
            .ok_or_else(|| "Aethel issuance names an unknown guarantee".to_string())?;
        validate_provider_runtime(
            state,
            guarantee.provider_id,
            ProviderCapability::Guarantor,
            timestamp,
        )?;
    }
    if let Some(quote_id) = request.funding_quote_id {
        let quote = state
            .aethel
            .funding_quotes
            .get(&id_key(&quote_id))
            .ok_or_else(|| "Aethel issuance names an unknown funding quote".to_string())?;
        validate_provider_runtime(
            state,
            quote.provider_id,
            ProviderCapability::LiquidityProvider,
            timestamp,
        )?;
    }
    Ok(())
}

pub(super) fn require_active_asset(
    state: &State,
    asset_id: [u8; 32],
    name: &str,
) -> Result<(), String> {
    if !state
        .assets
        .get(&id_key(&asset_id))
        .is_some_and(|asset| asset.active)
    {
        return Err(format!("{name} is inactive or unknown"));
    }
    Ok(())
}

pub(super) fn require_active_participant(
    state: &State,
    participant_id: [u8; 32],
) -> Result<&defmi::participant::ParticipantRecord, String> {
    let participant = state
        .participant_registry
        .participants
        .get(&id_key(&participant_id))
        .ok_or_else(|| "Aethel references an unknown DeFMI participant".to_string())?;
    if participant.status != ParticipantStatus::Active {
        return Err("Aethel references an inactive DeFMI participant".into());
    }
    Ok(participant)
}

pub(in crate::execution) fn ensure_global_operation_unused(
    state: &State,
    operation_id: [u8; 32],
) -> Result<(), String> {
    if operation_id == ZERO || state.operations.contains_key(&id_key(&operation_id)) {
        return Err("Aethel operation identifier was already used".into());
    }
    Ok(())
}

pub(in crate::execution) fn record_global_operation(
    state: &mut State,
    operation_id: [u8; 32],
    statement: [u8; 32],
) {
    state.operations.insert(id_key(&operation_id), statement);
}

pub(super) fn base64_field(params: &Map<String, Value>, name: &str) -> Result<Vec<u8>, String> {
    let encoded = params
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{name} must be base64"))?;
    BASE64
        .decode(encoded)
        .map_err(|_| format!("{name} is not valid base64"))
}

pub(super) fn require_aethel_artifact_keys(params: &Map<String, Value>) -> Result<(), String> {
    if params.contains_key("subjectProof") {
        require_keys(
            params,
            &["request", "subjectProof", "approval", "expectedBeforeRoot"],
        )
    } else {
        require_keys(params, &["request", "approval", "expectedBeforeRoot"])
    }
}

/// The holder's DeKYX presentation for exactly this artifact. The book hands
/// it to the DeKYX qualification port stored beside it.
pub(super) fn confidential_subject_proof(
    params: &Map<String, Value>,
) -> Result<Option<AnonymousPresentation>, String> {
    params
        .contains_key("subjectProof")
        .then(|| domain_field(params, "subjectProof"))
        .transpose()
}

pub(in crate::execution) fn domain_field<T: DeserializeOwned>(
    params: &Map<String, Value>,
    name: &str,
) -> Result<T, String> {
    let mut value = params
        .get(name)
        .cloned()
        .ok_or_else(|| format!("missing {name}"))?;
    normalize_hex(&mut value, Some(name))?;
    serde_json::from_value(value).map_err(|error| format!("invalid {name}: {error}"))
}

/// The public RPC uses hex for binary fields while Aethel's consensus structs
/// use fixed arrays. Only exact 32-byte values and explicitly named signatures
/// are transformed; ordinary enum and policy strings are left untouched.
pub(super) fn normalize_hex(value: &mut Value, field_name: Option<&str>) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            // Crypto registry identifiers are opaque strings, even when their
            // spelling happens to be 64 hexadecimal characters.
            let key_record = map.contains_key("suite")
                && map.contains_key("key_version")
                && map.contains_key("public_key")
                && map.contains_key("purpose");
            let authority_signature = map.contains_key("memberId")
                && map.contains_key("keyId")
                && map.contains_key("keyVersion")
                && map.contains_key("signature");
            for (name, child) in map.iter_mut() {
                if (key_record
                    && matches!(name.as_str(), "key_id" | "participant_id" | "dekyx_binding"))
                    || (authority_signature && name == "keyId")
                {
                    continue;
                }
                normalize_hex(child, Some(name))?;
            }
        }
        Value::Array(values) => {
            for child in values {
                normalize_hex(child, field_name)?;
            }
        }
        Value::String(encoded)
            if (encoded.len() == 64
                || field_name.is_some_and(|name| {
                    name.to_ascii_lowercase().contains("signature")
                        || matches!(name, "classical" | "pq" | "public_key" | "pq_public_key")
                })) =>
        {
            let bytes = hex::decode(&*encoded)
                .map_err(|_| format!("{} is not hexadecimal", field_name.unwrap_or("field")))?;
            if encoded.len() == 64 && bytes.len() != 32 {
                return Err(format!(
                    "{} must be 32 bytes",
                    field_name.unwrap_or("field")
                ));
            }
            *value = Value::Array(
                bytes
                    .into_iter()
                    .map(|byte| Value::Number(Number::from(byte)))
                    .collect(),
            );
        }
        _ => {}
    }
    Ok(())
}
