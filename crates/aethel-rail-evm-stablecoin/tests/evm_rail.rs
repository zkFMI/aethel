//! End-to-end Aethel book lifecycle driven through `EvmStablecoinRail`:
//! guarantee backing, funding reservation, EVM-verified issuance, EVM-verified
//! guarantee claim after default, and off-chain PQ-signed hold release.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};

use aethel_core::{
    AethelBook, AethelError, CreditDecision, DefaultAttestation, FundingBacking, FundingQuote,
    GuaranteeAuthority, GuaranteeBacking, GuaranteeClaim, GuaranteeCommitment, GuaranteeRelease,
    GuaranteeStatus, LossLayer, ProviderCapability, ProviderDefinition, ProviderStatus,
    ReceivableIssuance, ReceivableSeries, ReceivableStatus, RegisterProvider, RegisterSeries,
    RegisterStream, SeriesPolicy, SettlementRail, StreamState, StreamStatus, StreamTransition,
    SubjectKind,
};
use aethel_provider_sdk::{test_support as provider_fixture, SignedArtifact};
use aethel_rail_evm_stablecoin::{
    sign, EvmActionAttestation, EvmRailError, EvmSettledAction, EvmStablecoinRail,
    EvmStablecoinRailSnapshot, EvmStablecoinWitness, HoldRecord, HoldStatus, OperatorStatus,
    PqOperator, RecordHold, RecordReservation, RegisterPqOperator, ReservationRecord,
    ReservationStatus, SettlementSyncStatus,
};
use aethel_types::id_key;
use deccp_core::{
    AuthorityMember, AuthoritySet, ClearingLeg, NettingMode, NettingProposal, QuorumApproval,
};
use deccp_evm_settlement::{
    abi::{topic_cycle_settled, topic_erc20_transfer, word_address, word_u128, word_u64},
    rpc::{EvmBlockHeader, EvmLog, EvmRpcEndpoint, EvmTxReceipt, MultiRpcQuorumClient},
    EvmAddress, EvmFinalityPolicy, EvmFinalityVerifier, EvmSettlementError,
    ParticipantSettlementEndpoint, StablecoinAssetSpec, StablecoinSettlementPlan,
};
use ed25519_dalek::SigningKey;
use zkfmi_crypto::{
    hybrid::signature::{HybridSignature, HybridSigner},
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    suite::{Suite, SuiteId},
    traits::Signer as _,
};

fn id(b: u8) -> [u8; 32] {
    [b; 32]
}

fn addr(b: u8) -> EvmAddress {
    let mut a = [0u8; 20];
    a[19] = b;
    a
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&id(seed))
}

fn empty_sig() -> HybridSignature {
    HybridSignature {
        classical: Vec::new(),
        pq: Vec::new(),
    }
}

fn sign_artifact<A: SignedArtifact>(artifact: &mut A, key: &SigningKey) {
    aethel_provider_sdk::sign_artifact(
        artifact,
        &provider_fixture::ed25519_signer(key),
        &provider_fixture::ed25519_key_record(key, 1),
    )
    .unwrap();
}

fn make_pq_key(
    participant: &str,
    key_id: &str,
    purpose: KeyPurpose,
    s: &HybridSigner,
) -> KeyRecord {
    KeyRecord {
        participant_id: ParticipantId::new(participant).unwrap(),
        key_id: KeyId::new(key_id).unwrap(),
        suite: Suite::new(SuiteId::Ed25519MlDsa65),
        key_version: 1,
        purpose,
        public_key: s.public_key(),
        not_before: 1,
        not_after: 2_000_000_000,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    }
}

struct StaticRpc {
    chain_id: u64,
    latest: EvmBlockHeader,
    finalized: EvmBlockHeader,
    blocks: BTreeMap<u64, EvmBlockHeader>,
    receipts: BTreeMap<[u8; 32], EvmTxReceipt>,
    receipt_queries: AtomicUsize,
}

impl EvmRpcEndpoint for StaticRpc {
    fn endpoint_name(&self) -> &str {
        "static-rpc"
    }
    fn chain_id(&self) -> Result<u64, EvmSettlementError> {
        Ok(self.chain_id)
    }
    fn block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, EvmSettlementError> {
        match tag {
            "latest" => Ok(self.latest.clone()),
            "finalized" => Ok(self.finalized.clone()),
            _ => Err(EvmSettlementError::RpcError("bad tag".into())),
        }
    }
    fn block_by_number(&self, number: u64) -> Result<EvmBlockHeader, EvmSettlementError> {
        self.blocks
            .get(&number)
            .cloned()
            .ok_or_else(|| EvmSettlementError::RpcError("missing block".into()))
    }
    fn transaction_receipt(
        &self,
        tx_hash: [u8; 32],
    ) -> Result<Option<EvmTxReceipt>, EvmSettlementError> {
        self.receipt_queries.fetch_add(1, Ordering::SeqCst);
        Ok(self.receipts.get(&tx_hash).cloned())
    }
}

#[allow(clippy::too_many_arguments)]
fn make_plan_and_receipt(
    spec: &StablecoinAssetSpec,
    authorities: &AuthoritySet,
    gov_signer: &HybridSigner,
    cycle_tag: u8,
    amount: u128,
    now: u64,
    tx_hash: [u8; 32],
    block_hash: [u8; 32],
    block_number: u64,
) -> (StablecoinSettlementPlan, EvmTxReceipt) {
    let payer_id = id(11);
    let payee_id = id(12);
    let rail_id = spec.rail_id().unwrap();
    let asset_id = spec.asset_id().unwrap();
    let p1_s = HybridSigner::generate().unwrap();
    let p2_s = HybridSigner::generate().unwrap();
    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        payer_id,
        ParticipantSettlementEndpoint::sign_new(
            payer_id,
            rail_id,
            addr(0x11),
            Some("sygnum".into()),
            1,
            now + 10_000,
            make_pq_key("payer", "payer-key", KeyPurpose::Attestation, &p1_s),
            &p1_s,
        )
        .unwrap(),
    );
    endpoints.insert(
        payee_id,
        ParticipantSettlementEndpoint::sign_new(
            payee_id,
            rail_id,
            addr(0x12),
            Some("taurus".into()),
            1,
            now + 10_000,
            make_pq_key("payee", "payee-key", KeyPurpose::Attestation, &p2_s),
            &p2_s,
        )
        .unwrap(),
    );

    let proposal = NettingProposal {
        cycle_id: id(cycle_tag),
        mode: NettingMode::NetNet,
        obligation_root: id(cycle_tag + 1),
        legs: vec![ClearingLeg {
            payer_id,
            payee_id,
            asset_id,
            amount,
            instruction_context_digest: id(cycle_tag + 2),
        }],
        risk_debits: BTreeMap::new(),
        proposal_digest: id(cycle_tag + 3),
    };
    let approval = QuorumApproval::sign(
        authorities,
        proposal.proposal_digest,
        &[(id(1), gov_signer)],
    )
    .unwrap();

    let plan = StablecoinSettlementPlan::from_netting_proposal(
        id(70),
        spec.clone(),
        &proposal,
        id(cycle_tag + 4),
        authorities,
        approval,
        &endpoints,
        now + 1_000,
        now,
    )
    .unwrap();

    let mut cycle_data = Vec::with_capacity(128);
    cycle_data.extend_from_slice(&word_address(spec.token_address));
    cycle_data.extend_from_slice(&plan.legs_hash());
    cycle_data.extend_from_slice(&word_u64(1));
    cycle_data.extend_from_slice(&word_u64(u64::from(spec.mode.router_mode_code())));
    let receipt = EvmTxReceipt {
        tx_hash,
        block_hash,
        block_number,
        status: 1,
        logs: vec![
            EvmLog {
                address: spec.token_address,
                topics: vec![
                    topic_erc20_transfer(),
                    word_address(addr(0x11)),
                    word_address(addr(0x12)),
                ],
                data: word_u128(amount).to_vec(),
                log_index: 0,
                removed: false,
            },
            EvmLog {
                address: spec.router_address,
                topics: vec![
                    topic_cycle_settled(),
                    plan.cycle_id,
                    plan.proposal_digest,
                    plan.obligation_root,
                ],
                data: cycle_data,
                log_index: 1,
                removed: false,
            },
        ],
    };
    (plan, receipt)
}

#[test]
fn aethel_issuance_claim_and_release_over_evm_stablecoin_rail() {
    let now = 1_700_000_000u64;
    let spec = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x99));
    let gov = HybridSigner::generate().unwrap();
    let authorities = AuthoritySet {
        epoch: 1,
        threshold: 1,
        members: vec![AuthorityMember {
            member_id: id(1),
            key: make_pq_key("gov", "gov-k1", KeyPurpose::Governance, &gov),
        }],
    };

    let issue_tx = id(0xA1);
    let claim_tx = id(0xA2);
    let (issue_plan, issue_rec) = make_plan_and_receipt(
        &spec,
        &authorities,
        &gov,
        40,
        500_000_000,
        now,
        issue_tx,
        id(0xB1),
        100,
    );
    let (claim_plan, claim_rec) = make_plan_and_receipt(
        &spec,
        &authorities,
        &gov,
        50,
        500_000_000,
        now,
        claim_tx,
        id(0xB2),
        101,
    );

    let mut blocks = BTreeMap::new();
    blocks.insert(
        100,
        EvmBlockHeader {
            number: 100,
            hash: id(0xB1),
            timestamp: now + 10,
        },
    );
    blocks.insert(
        101,
        EvmBlockHeader {
            number: 101,
            hash: id(0xB2),
            timestamp: now + 20,
        },
    );
    let mut receipts = BTreeMap::new();
    receipts.insert(issue_tx, issue_rec);
    receipts.insert(claim_tx, claim_rec);

    let rpc = StaticRpc {
        chain_id: 1,
        latest: EvmBlockHeader {
            number: 110,
            hash: id(0xFF),
            timestamp: now + 100,
        },
        finalized: EvmBlockHeader {
            number: 105,
            hash: id(0xFE),
            timestamp: now + 50,
        },
        blocks,
        receipts,
        receipt_queries: AtomicUsize::new(0),
    };
    let quorum = MultiRpcQuorumClient::new(vec![Box::new(rpc)], 1).unwrap();
    let verifier = EvmFinalityVerifier::new(quorum, EvmFinalityPolicy::production_finalized(3));

    let op_signer = HybridSigner::generate().unwrap();
    let mut rail = EvmStablecoinRail::new(spec, &authorities, &verifier).unwrap();
    let op_id = id(200);
    rail.register_operator(RegisterPqOperator {
        operation_id: id(201),
        operator: PqOperator {
            operator_id: op_id,
            key: make_pq_key("rail-op", "op-k1", KeyPurpose::Attestation, &op_signer),
            valid_from: 1,
            valid_until: now + 100_000,
            status: OperatorStatus::Active,
        },
    })
    .unwrap();

    // Register Aethel providers, stream (pinned to canonical USDC asset_id), and series.
    let mut book = AethelBook::default();
    let mk_provider = |byte: u8, caps: &[ProviderCapability]| {
        let key = signer(100 + byte);
        RegisterProvider {
            operation_id: id(10 + byte),
            provider: ProviderDefinition {
                provider_id: id(byte),
                participant_id: id(byte + 40),
                capabilities: caps.iter().copied().collect::<BTreeSet<_>>(),
                public_key: key.verifying_key().to_bytes(),
                artifact_key: provider_fixture::ed25519_key_record(&key, 1),
                policy_registry_digest: id(byte + 80),
                guarantee_authority: caps.contains(&ProviderCapability::Guarantor).then_some(
                    GuaranteeAuthority {
                        rail_id: rail.rail_id(),
                        authority_id: id(43),
                    },
                ),
                valid_from: 1,
                valid_until: now + 100_000,
                sequence: 0,
                status: ProviderStatus::Active,
                retired_keys: Vec::new(),
            },
        }
    };
    for (b, c) in [
        (1u8, vec![ProviderCapability::StreamAttestor]),
        (2, vec![ProviderCapability::CreditAssessor]),
        (3, vec![ProviderCapability::Guarantor]),
        (4, vec![ProviderCapability::LiquidityProvider]),
        (6, vec![ProviderCapability::Servicer]),
    ] {
        book.register_provider(mk_provider(b, &c), 10).unwrap();
    }

    let kind = id(0x1d);
    let mut reg_stream = RegisterStream {
        operation_id: id(29),
        attestor_provider_id: id(1),
        state: StreamState {
            stream_id: id(20),
            kind_digest: kind,
            payer_commitment: id(21),
            payee_commitment: id(22),
            settlement_asset_id: rail.asset_id(),
            source_domain_digest: id(24),
            terms_digest: id(25),
            event_root: id(26),
            accrued_commitment: id(27),
            paid_commitment: [0; 32],
            eligible_commitment: id(28),
            pledged_commitment: [0; 32],
            as_of: now,
            version: 1,
            status: StreamStatus::Active,
        },
        source_evidence_digest: id(31),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut reg_stream, &signer(101));
    book.register_stream(reg_stream, now).unwrap();

    book.register_series(
        RegisterSeries {
            operation_id: id(30),
            series: ReceivableSeries {
                series_id: id(34),
                aethel_domain_id: id(39),
                stream_id: id(20),
                receivable_asset_id: id(35),
                issuer_participant_id: id(36),
                policy: SeriesPolicy {
                    requires_credit_decision: true,
                    requires_guarantee: true,
                    requires_funding_reservation: true,
                    requires_confidential_subject: false,
                    subject_kind: SubjectKind::LegalEntity,
                    required_qualifications: Vec::new(),
                    accepted_issuer_namespace_digest: None,
                    accepted_stream_kind: Some(kind),
                    allow_secondary_transfer: true,
                    eligibility_policy_digest: id(37),
                    claim_policy_digest: id(38),
                },
                valid_from: 1,
                maturity: now + 50_000,
                sequence: 0,
                status: ReceivableStatus::Active,
            },
        },
        now,
    )
    .unwrap();

    // Credit decision
    let stream_root = book.stream(&id(20)).unwrap().state.root().unwrap();
    let mut decision = CreditDecision {
        operation_id: id(51),
        decision_id: id(52),
        request_id: id(50),
        provider_id: id(2),
        series_id: id(34),
        stream_state_version: 1,
        stream_state_root: stream_root,
        model_digest: id(53),
        policy_digest: id(54),
        decision_terms_commitment: id(55),
        proof_digest: None,
        valid_until: now + 5_000,
        nonce: id(57),
        signature: Vec::new(),
    };
    sign_artifact(&mut decision, &signer(102));
    book.record_credit_decision(decision, now).unwrap();

    // PQ-signed guarantee hold + funding reservation on the EVM rail
    let mut hold_req = RecordHold {
        operation_id: id(202),
        operator_id: op_id,
        hold: HoldRecord {
            facility_id: id(62),
            hold_id: id(63),
            authority_id: id(43),
            asset_id: rail.asset_id(),
            coverage_commitment: id(64),
            expires_at: now + 5_000,
            status: HoldStatus::Active,
            settlement_digest: None,
        },
        signature: empty_sig(),
    };
    sign::hold(&mut hold_req, &rail.asset_id(), &op_signer).unwrap();
    rail.record_hold(hold_req, now).unwrap();

    let mut res_req = RecordReservation {
        operation_id: id(203),
        operator_id: op_id,
        reservation: ReservationRecord {
            reservation_id: id(72),
            asset_id: rail.asset_id(),
            amount_commitment: id(73),
            expires_at: now + 5_000,
            status: ReservationStatus::Active,
        },
        signature: empty_sig(),
    };
    sign::reservation(&mut res_req, &rail.asset_id(), &op_signer).unwrap();
    rail.record_reservation(res_req, now).unwrap();

    let mut guarantee = GuaranteeCommitment {
        operation_id: id(60),
        guarantee_id: id(61),
        request_id: id(50),
        provider_id: id(3),
        series_id: id(34),
        stream_state_version: 1,
        stream_state_root: stream_root,
        credit_decision_id: Some(id(52)),
        backing: GuaranteeBacking {
            rail_id: rail.rail_id(),
            facility_id: id(62),
            hold_id: id(63),
        },
        coverage_commitment: id(64),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(65),
        claim_policy_digest: id(38),
        proof_digest: None,
        valid_until: now + 4_000,
        nonce: id(67),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_artifact(&mut guarantee, &signer(103));
    book.record_guarantee(&rail, guarantee, now).unwrap();

    let mut quote = FundingQuote {
        operation_id: id(70),
        quote_id: id(71),
        request_id: id(50),
        provider_id: id(4),
        series_id: id(34),
        stream_state_version: 1,
        stream_state_root: stream_root,
        credit_decision_id: Some(id(52)),
        guarantee_id: Some(id(61)),
        backing: FundingBacking {
            rail_id: rail.rail_id(),
            asset_id: rail.asset_id(),
            reservation_id: id(72),
        },
        advance_commitment: id(73),
        price_commitment: id(74),
        quote_terms_digest: id(75),
        policy_digest: id(76),
        proof_digest: None,
        valid_until: now + 4_000,
        nonce: id(78),
        signature: Vec::new(),
        bound_issuance_id: None,
    };
    sign_artifact(&mut quote, &signer(104));
    book.record_funding_quote(&rail, quote, now).unwrap();

    // H-03: Failed apply_onchain_settlement (unknown reservation) must NOT mutate
    // rail state or poison `used_operations`, so retrying with valid state succeeds.
    let issue_verified = verifier
        .verify_plan_settlement(&authorities, &issue_plan, issue_tx, now + 60)
        .unwrap();
    let snap_before_err = rail.snapshot();
    let mut bad_res_att = EvmActionAttestation {
        attestation_id: id(204),
        operator_id: op_id,
        rail_id: rail.rail_id(),
        instruction_digest: issue_plan.plan_digest().unwrap(),
        evm_receipt_digest: issue_verified.receipt.receipt_digest,
        proof_digest: Some(issue_plan.pqc_conservation_digest),
        action: EvmSettledAction::Issue {
            issuance_id: id(91),
            request_id: id(50),
            series_id: id(34),
            receivable_reference: id(92),
            face_value_commitment: id(94),
            owner_commitment: id(93),
            reservation_id: Some(id(250)), // non-existent reservation
        },
        settled_at: now + 30,
        signature: empty_sig(),
    };
    sign::action(&mut bad_res_att, &op_signer).unwrap();
    assert_eq!(
        rail.apply_onchain_settlement(&issue_plan, issue_tx, bad_res_att, now + 60)
            .unwrap_err(),
        EvmRailError::UnknownReservation
    );
    assert_eq!(rail.snapshot(), snap_before_err);

    // Legitimate retry reusing attestation_id `id(204)` succeeds cleanly!
    let mut issue_att = EvmActionAttestation {
        attestation_id: id(204),
        operator_id: op_id,
        rail_id: rail.rail_id(),
        instruction_digest: issue_plan.plan_digest().unwrap(),
        evm_receipt_digest: issue_verified.receipt.receipt_digest,
        proof_digest: Some(issue_plan.pqc_conservation_digest),
        action: EvmSettledAction::Issue {
            issuance_id: id(91),
            request_id: id(50),
            series_id: id(34),
            receivable_reference: id(92),
            face_value_commitment: id(94),
            owner_commitment: id(93),
            reservation_id: Some(id(72)),
        },
        settled_at: now + 30,
        signature: empty_sig(),
    };
    sign::action(&mut issue_att, &op_signer).unwrap();
    rail.apply_onchain_settlement(&issue_plan, issue_tx, issue_att.clone(), now + 60)
        .unwrap();

    // H-04 & H-05: Simulate crash after rail apply before AethelBook commit ->
    // serialize snapshot -> restore -> verify pending_book_reconciliations -> resume book commit!
    let raw_snapshot = serde_json::to_vec(&rail.snapshot()).unwrap();
    let parsed_snapshot: EvmStablecoinRailSnapshot = serde_json::from_slice(&raw_snapshot).unwrap();
    let mut rail = EvmStablecoinRail::restore(parsed_snapshot, &authorities, &verifier).unwrap();
    rail.validate().unwrap();
    assert_eq!(rail.pending_book_reconciliations().len(), 1);
    assert_eq!(
        rail.sync_status(&issue_verified.receipt.receipt_digest),
        Some(SettlementSyncStatus::AppliedToRailPendingBook)
    );

    let issuance = ReceivableIssuance {
        operation_id: id(90),
        issuance_id: id(91),
        request_id: id(50),
        series_id: id(34),
        receivable_reference: id(92),
        owner_commitment: id(93),
        face_value_commitment: id(94),
        before_stream_state_version: 1,
        before_stream_state_root: stream_root,
        after_pledged_commitment: id(95),
        allocation_nullifier: id(96),
        credit_decision_id: Some(id(52)),
        guarantee_id: Some(id(61)),
        funding_quote_id: Some(id(71)),
        evidence: issue_att.evidence().unwrap(),
        issued_at: now + 60,
    };
    let issue_witness = EvmStablecoinWitness::OnChain {
        plan: Box::new(issue_plan),
        tx_hash: issue_tx,
        attestation: issue_att,
    };
    book.issue_receivable(&rail, issuance, &issue_witness, now + 60)
        .unwrap();
    let book_root_after_issue = book.root().unwrap();
    rail.reconcile_book_commit(
        &issue_verified.receipt.receipt_digest,
        book_root_after_issue,
        now + 61,
    )
    .unwrap();
    assert!(rail.pending_book_reconciliations().is_empty());
    assert_eq!(
        rail.sync_status(&issue_verified.receipt.receipt_digest),
        Some(SettlementSyncStatus::ReconciledWithBook {
            book_root: book_root_after_issue,
            reconciled_at: now + 61,
        })
    );
    assert_eq!(
        book.guarantees.get(&id_key(&id(61))).unwrap().status,
        GuaranteeStatus::Bound
    );
    book.validate().unwrap();

    // Stream default -> EVM-verified guarantee claim payout
    let current = book.stream(&id(20)).unwrap().state.clone();
    let mut defaulted = current.clone();
    defaulted.version += 1;
    defaulted.as_of = now + 65;
    defaulted.status = StreamStatus::Defaulted;
    let mut transition = StreamTransition {
        operation_id: id(160),
        attestor_provider_id: id(1),
        before_state_root: current.root().unwrap(),
        after_state: defaulted.clone(),
        source_evidence_digest: id(161),
        proof_digest: None,
        signature: Vec::new(),
    };
    sign_artifact(&mut transition, &signer(101));
    book.transition_stream(transition, now + 65).unwrap();

    let mut default_att = DefaultAttestation {
        operation_id: id(170),
        attestation_id: id(171),
        provider_id: id(6),
        stream_id: id(20),
        stream_state_version: defaulted.version,
        stream_state_root: defaulted.root().unwrap(),
        event_digest: id(172),
        reason_digest: id(173),
        observed_at: now + 66,
        signature: Vec::new(),
    };
    sign_artifact(&mut default_att, &signer(106));
    book.record_default(default_att, now + 66).unwrap();

    let claim_verified = verifier
        .verify_plan_settlement(&authorities, &claim_plan, claim_tx, now + 80)
        .unwrap();
    let mut claim_att = EvmActionAttestation {
        attestation_id: id(205),
        operator_id: op_id,
        rail_id: rail.rail_id(),
        instruction_digest: claim_plan.plan_digest().unwrap(),
        evm_receipt_digest: claim_verified.receipt.receipt_digest,
        proof_digest: Some(claim_plan.pqc_conservation_digest),
        action: EvmSettledAction::Claim {
            claim_id: id(181),
            issuance_id: id(91),
            hold_id: id(63),
            amount_commitment: id(64),
            recipient_commitment: id(182),
        },
        settled_at: now + 70,
        signature: empty_sig(),
    };
    sign::action(&mut claim_att, &op_signer).unwrap();
    rail.apply_onchain_settlement(&claim_plan, claim_tx, claim_att.clone(), now + 80)
        .unwrap();

    let claim = GuaranteeClaim {
        operation_id: id(183),
        claim_id: id(181),
        guarantee_id: id(61),
        issuance_id: id(91),
        default_attestation_id: id(171),
        claim_amount_commitment: id(64),
        recovery_recipient_commitment: id(182),
        evidence: claim_att.evidence().unwrap(),
        claimed_at: now + 80,
    };
    let claim_witness = EvmStablecoinWitness::OnChain {
        plan: Box::new(claim_plan),
        tx_hash: claim_tx,
        attestation: claim_att,
    };

    // Fail-closed: wrong recovery recipient must be rejected.
    let mut bad_claim = claim.clone();
    bad_claim.recovery_recipient_commitment = id(184);
    assert!(matches!(
        book.claim_guarantee(&rail, bad_claim, &claim_witness, now + 80),
        Err(AethelError::Rail(_))
    ));

    book.claim_guarantee(&rail, claim, &claim_witness, now + 80)
        .unwrap();
    assert_eq!(
        book.guarantees.get(&id_key(&id(61))).unwrap().status,
        GuaranteeStatus::Claimed
    );
    book.validate().unwrap();

    // Off-chain PQ-signed release of an unused hold
    let mut hold2 = RecordHold {
        operation_id: id(206),
        operator_id: op_id,
        hold: HoldRecord {
            facility_id: id(62),
            hold_id: id(163),
            authority_id: id(43),
            asset_id: rail.asset_id(),
            coverage_commitment: id(64),
            expires_at: now + 5_000,
            status: HoldStatus::Active,
            settlement_digest: None,
        },
        signature: empty_sig(),
    };
    sign::hold(&mut hold2, &rail.asset_id(), &op_signer).unwrap();
    rail.record_hold(hold2, now + 80).unwrap();

    let mut g2 = GuaranteeCommitment {
        operation_id: id(160 + 1),
        guarantee_id: id(162),
        request_id: id(150),
        provider_id: id(3),
        series_id: id(34),
        stream_state_version: defaulted.version,
        stream_state_root: defaulted.root().unwrap(),
        credit_decision_id: None,
        backing: GuaranteeBacking {
            rail_id: rail.rail_id(),
            facility_id: id(62),
            hold_id: id(163),
        },
        coverage_commitment: id(64),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(165),
        claim_policy_digest: id(38),
        proof_digest: None,
        valid_until: now + 4_000,
        nonce: id(167),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_artifact(&mut g2, &signer(103));
    book.record_guarantee(&rail, g2, now + 80).unwrap();

    let mut rel_att = EvmActionAttestation {
        attestation_id: id(207),
        operator_id: op_id,
        rail_id: rail.rail_id(),
        instruction_digest: id(180),
        evm_receipt_digest: [0; 32],
        proof_digest: None,
        action: EvmSettledAction::Release {
            guarantee_id: id(162),
            hold_id: id(163),
        },
        settled_at: now + 85,
        signature: empty_sig(),
    };
    sign::action(&mut rel_att, &op_signer).unwrap();
    rail.apply_release(rel_att.clone(), now + 90).unwrap();

    let mut release = GuaranteeRelease {
        operation_id: id(188),
        guarantee_id: id(162),
        provider_id: id(3),
        evidence: rel_att.evidence().unwrap(),
        released_at: now + 90,
        signature: Vec::new(),
    };
    sign_artifact(&mut release, &signer(103));
    book.release_guarantee(
        &rail,
        release,
        &EvmStablecoinWitness::Release(rel_att),
        now + 90,
    )
    .unwrap();
    assert_eq!(
        book.guarantees.get(&id_key(&id(162))).unwrap().status,
        GuaranteeStatus::Released
    );

    // Replay of release on already-released hold must fail closed without mutating state.
    let snap_before_replay = rail.snapshot();
    let mut replay_att = EvmActionAttestation {
        attestation_id: id(208),
        operator_id: op_id,
        rail_id: rail.rail_id(),
        instruction_digest: id(180),
        evm_receipt_digest: [0; 32],
        proof_digest: None,
        action: EvmSettledAction::Release {
            guarantee_id: id(162),
            hold_id: id(163),
        },
        settled_at: now + 85,
        signature: empty_sig(),
    };
    sign::action(&mut replay_att, &op_signer).unwrap();
    assert_eq!(
        rail.apply_release(replay_att, now + 95).unwrap_err(),
        EvmRailError::HoldUnavailable
    );
    assert_eq!(rail.snapshot(), snap_before_replay);

    // H-04: Tampering a persisted snapshot fails closed on restore().
    let mut tampered_snap = rail.snapshot();
    tampered_snap.rail_id = id(0xEE);
    assert_eq!(
        EvmStablecoinRail::restore(tampered_snap, &authorities, &verifier)
            .err()
            .unwrap(),
        EvmRailError::InvalidSpec
    );
}
