//! Durable host-side coordinator for [`EvmStablecoinRail`].
//!
//! Bridges the EVM stablecoin rail's two-phase state machine
//! (`AppliedToRailPendingBook` → `ReconciledWithBook`) into the Aethel host
//! runtime with atomic `fsync`ed snapshot persistence, OS advisory file
//! locking, and crash-restart reconciliation against canonical [`AethelBook`]
//! state.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use aethel_core::{
    AethelBook, GuaranteeClaim, GuaranteeRelease, ReceivableIssuance, SettlementRail,
};
use aethel_rail_evm_stablecoin::{
    EvmActionAttestation, EvmSettledAction, EvmStablecoinRail, EvmStablecoinRailSnapshot,
    EvmStablecoinWitness, RecordHold, RecordReservation, RegisterPqOperator,
};
use aethel_types::{id_key, Commitment};
use deccp_core::AuthoritySet;
use deccp_evm_settlement::{
    EvmFinalityVerifier, StablecoinAssetSpec, StablecoinSettlementPlan, VerifiedEvmSettlement,
};

const SNAPSHOT_FILE: &str = "evm-rail-snapshot.json";
const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;

/// Result of reconciling pending EVM rail settlements against canonical
/// [`AethelBook`] state on host startup or after an interrupted commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmReconciliationReport {
    /// Settlement digests already present in `AethelBook` and now marked
    /// `ReconciledWithBook` in the persisted rail snapshot.
    pub reconciled: Vec<Commitment>,
    /// Rail settlements that remain `AppliedToRailPendingBook` because the
    /// corresponding `AethelBook` transition has not yet committed.
    pub still_pending: Vec<(Commitment, EvmActionAttestation)>,
}

/// Single-writer durable store for [`EvmStablecoinRailSnapshot`].
pub struct EvmRailStore {
    directory: PathBuf,
    _lock: File,
}

impl EvmRailStore {
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, String> {
        let directory = directory.as_ref();
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(directory) {
            Ok(()) => {
                File::open(
                    directory
                        .parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or(Path::new(".")),
                )
                .and_then(|file| file.sync_all())
                .map_err(|error| error.to_string())?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
        Self::open_existing(directory)
    }

    pub fn open_existing(directory: impl AsRef<Path>) -> Result<Self, String> {
        let directory = directory.as_ref();
        let metadata = fs::symlink_metadata(directory).map_err(|error| error.to_string())?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("EVM rail store must be a private directory (mode 0700)".into());
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(".lock"))
            .map_err(|error| error.to_string())?;
        lock.try_lock()
            .map_err(|error| format!("EVM rail store is already in use: {error}"))?;
        Ok(Self {
            directory: directory.to_path_buf(),
            _lock: lock,
        })
    }

    pub fn save(&self, snapshot: &EvmStablecoinRailSnapshot) -> Result<(), String> {
        let encoded = serde_json::to_vec(snapshot).map_err(|error| error.to_string())?;
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err("EVM rail snapshot exceeds size limit".into());
        }
        let path = self.directory.join(SNAPSHOT_FILE);
        let temporary = path.with_extension("tmp");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|error| error.to_string())?;
        file.write_all(&encoded)
            .and_then(|()| file.sync_all())
            .map_err(|error| error.to_string())?;
        fs::rename(temporary, path).map_err(|error| error.to_string())?;
        File::open(&self.directory)
            .and_then(|file| file.sync_all())
            .map_err(|error| error.to_string())
    }

    pub fn load(&self) -> Result<EvmStablecoinRailSnapshot, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.directory.join(SNAPSHOT_FILE))
            .map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        file.take(MAX_SNAPSHOT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err("EVM rail snapshot exceeds size limit".into());
        }
        serde_json::from_slice(&bytes).map_err(|error| error.to_string())
    }
}

/// Host runtime coordinator wrapping [`EvmStablecoinRail`] with crash-safe
/// snapshot persistence and idempotent `AethelBook` reconciliation.
pub struct EvmRailHostCoordinator<'a> {
    store: EvmRailStore,
    rail: EvmStablecoinRail<'a>,
    authorities: &'a AuthoritySet,
    verifier: &'a EvmFinalityVerifier,
}

impl<'a> EvmRailHostCoordinator<'a> {
    pub fn initialize(
        directory: impl AsRef<Path>,
        spec: StablecoinAssetSpec,
        authorities: &'a AuthoritySet,
        verifier: &'a EvmFinalityVerifier,
    ) -> Result<Self, String> {
        let store = EvmRailStore::open(directory)?;
        let rail =
            EvmStablecoinRail::new(spec, authorities, verifier).map_err(|e| e.to_string())?;
        store.save(&rail.snapshot())?;
        Ok(Self {
            store,
            rail,
            authorities,
            verifier,
        })
    }

    pub fn open(
        directory: impl AsRef<Path>,
        authorities: &'a AuthoritySet,
        verifier: &'a EvmFinalityVerifier,
    ) -> Result<Self, String> {
        let store = EvmRailStore::open_existing(directory)?;
        let snapshot = store.load()?;
        let rail = EvmStablecoinRail::restore(snapshot, authorities, verifier)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            store,
            rail,
            authorities,
            verifier,
        })
    }

    pub fn rail(&self) -> &EvmStablecoinRail<'a> {
        &self.rail
    }

    /// Executes `mutate` against a candidate rail clone, durably persists the
    /// resulting snapshot, and only publishes the mutated rail into `self`
    /// after `store.save()` succeeds (zero in-memory/on-disk divergence).
    fn mutate_and_persist<T, E: std::fmt::Display>(
        &mut self,
        mutate: impl FnOnce(&mut EvmStablecoinRail<'a>) -> Result<T, E>,
    ) -> Result<T, String> {
        let mut candidate =
            EvmStablecoinRail::restore(self.rail.snapshot(), self.authorities, self.verifier)
                .map_err(|e| e.to_string())?;
        let output = mutate(&mut candidate).map_err(|e| e.to_string())?;
        self.store.save(&candidate.snapshot())?;
        self.rail = candidate;
        Ok(output)
    }

    pub fn register_operator(&mut self, request: RegisterPqOperator) -> Result<(), String> {
        self.mutate_and_persist(|rail| rail.register_operator(request))
            .map(|_| ())
    }

    pub fn record_hold(&mut self, request: RecordHold, now: u64) -> Result<(), String> {
        self.mutate_and_persist(|rail| rail.record_hold(request, now))
            .map(|_| ())
    }

    pub fn record_reservation(
        &mut self,
        request: RecordReservation,
        now: u64,
    ) -> Result<(), String> {
        self.mutate_and_persist(|rail| rail.record_reservation(request, now))
            .map(|_| ())
    }

    /// Applies an EVM-finalized settlement to the rail and durably persists the
    /// rail snapshot in `AppliedToRailPendingBook` before any book write runs.
    pub fn apply_onchain_settlement(
        &mut self,
        plan: &StablecoinSettlementPlan,
        tx_hash: [u8; 32],
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<VerifiedEvmSettlement, String> {
        self.mutate_and_persist(|rail| {
            rail.apply_onchain_settlement(plan, tx_hash, attestation, now)
        })
    }

    /// Applies an off-chain PQ-signed hold release and durably persists the
    /// rail snapshot in `AppliedToRailPendingBook`.
    pub fn apply_release(
        &mut self,
        attestation: EvmActionAttestation,
        now: u64,
    ) -> Result<Commitment, String> {
        self.mutate_and_persist(|rail| rail.apply_release(attestation, now))
    }

    /// Commits a receivable issuance into `book`, requires `persist_book` to
    /// durably commit the updated `AethelBook` FIRST, and ONLY THEN marks the
    /// rail settlement `ReconciledWithBook`. If `persist_book` fails, `book` is
    /// left untouched and the rail stays `AppliedToRailPendingBook`.
    pub fn commit_issuance<F>(
        &mut self,
        book: &mut AethelBook,
        issuance: ReceivableIssuance,
        witness: &EvmStablecoinWitness,
        now: u64,
        persist_book: F,
    ) -> Result<Commitment, String>
    where
        F: FnOnce(&AethelBook) -> Result<(), String>,
    {
        let settlement_digest = issuance.evidence.settlement_digest;
        let mut next_book = book.clone();
        let statement = next_book
            .issue_receivable(&self.rail, issuance, witness, now)
            .map_err(|e| e.to_string())?;
        let book_root = next_book.root().map_err(|e| e.to_string())?;
        persist_book(&next_book)?;
        *book = next_book;
        self.mutate_and_persist(|rail| {
            rail.reconcile_book_commit(&settlement_digest, book_root, now)
        })?;
        Ok(statement)
    }

    /// Commits a guarantee claim into `book`, persists `book` FIRST, and only
    /// then marks the rail settlement `ReconciledWithBook`.
    pub fn commit_claim<F>(
        &mut self,
        book: &mut AethelBook,
        claim: GuaranteeClaim,
        witness: &EvmStablecoinWitness,
        now: u64,
        persist_book: F,
    ) -> Result<Commitment, String>
    where
        F: FnOnce(&AethelBook) -> Result<(), String>,
    {
        let settlement_digest = claim.evidence.settlement_digest;
        let mut next_book = book.clone();
        let statement = next_book
            .claim_guarantee(&self.rail, claim, witness, now)
            .map_err(|e| e.to_string())?;
        let book_root = next_book.root().map_err(|e| e.to_string())?;
        persist_book(&next_book)?;
        *book = next_book;
        self.mutate_and_persist(|rail| {
            rail.reconcile_book_commit(&settlement_digest, book_root, now)
        })?;
        Ok(statement)
    }

    /// Commits a guarantee release into `book`, persists `book` FIRST, and only
    /// then marks the rail settlement `ReconciledWithBook`.
    pub fn commit_release<F>(
        &mut self,
        book: &mut AethelBook,
        release: GuaranteeRelease,
        witness: &EvmStablecoinWitness,
        now: u64,
        persist_book: F,
    ) -> Result<Commitment, String>
    where
        F: FnOnce(&AethelBook) -> Result<(), String>,
    {
        let settlement_digest = release.evidence.settlement_digest;
        let mut next_book = book.clone();
        let statement = next_book
            .release_guarantee(&self.rail, release, witness, now)
            .map_err(|e| e.to_string())?;
        let book_root = next_book.root().map_err(|e| e.to_string())?;
        persist_book(&next_book)?;
        *book = next_book;
        self.mutate_and_persist(|rail| {
            rail.reconcile_book_commit(&settlement_digest, book_root, now)
        })?;
        Ok(statement)
    }

    /// Startup / crash-recovery reconciliation pass: scans all
    /// `AppliedToRailPendingBook` entries in the rail and marks any whose
    /// corresponding transition is already present in `book` as
    /// `ReconciledWithBook`, returning any entries that still need book commit.
    pub fn reconcile_pending_against_book(
        &mut self,
        book: &AethelBook,
        now: u64,
    ) -> Result<EvmReconciliationReport, String> {
        let rail_id = self.rail.rail_id();
        let pending: Vec<(Commitment, EvmActionAttestation)> = self
            .rail
            .pending_book_reconciliations()
            .into_iter()
            .map(|(digest, att)| (digest, att.clone()))
            .collect();
        if pending.is_empty() {
            return Ok(EvmReconciliationReport {
                reconciled: Vec::new(),
                still_pending: Vec::new(),
            });
        }
        let book_root = book.root().map_err(|e| e.to_string())?;
        let mut reconciled = Vec::new();
        let mut still_pending = Vec::new();
        for (settlement_digest, attestation) in pending {
            let committed = match &attestation.action {
                EvmSettledAction::Issue { issuance_id, .. } => {
                    book.issuances.get(&id_key(issuance_id)).is_some_and(|iss| {
                        iss.evidence.rail_id == rail_id
                            && iss.evidence.settlement_digest == settlement_digest
                    })
                }
                EvmSettledAction::Claim { claim_id, .. } => book
                    .guarantee_claims
                    .get(&id_key(claim_id))
                    .is_some_and(|claim| {
                        claim.evidence.rail_id == rail_id
                            && claim.evidence.settlement_digest == settlement_digest
                    }),
                EvmSettledAction::Release { guarantee_id, .. } => book
                    .guarantee_releases
                    .get(&id_key(guarantee_id))
                    .is_some_and(|rel| {
                        rel.evidence.rail_id == rail_id
                            && rel.evidence.settlement_digest == settlement_digest
                    }),
            };
            if committed {
                reconciled.push(settlement_digest);
            } else {
                still_pending.push((settlement_digest, attestation));
            }
        }
        if !reconciled.is_empty() {
            self.mutate_and_persist(|rail| -> Result<(), String> {
                for settlement_digest in &reconciled {
                    rail.reconcile_book_commit(settlement_digest, book_root, now)
                        .map_err(|e| e.to_string())?;
                }
                Ok(())
            })?;
        }
        Ok(EvmReconciliationReport {
            reconciled,
            still_pending,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use aethel_core::{
        ProviderCapability, ProviderDefinition, ProviderStatus, ReceivableSeries, ReceivableStatus,
        RegisterProvider, RegisterSeries, RegisterStream, SeriesPolicy, StreamState, StreamStatus,
        SubjectKind,
    };
    use aethel_provider_sdk::test_support as provider_fixture;
    use aethel_rail_evm_stablecoin::{sign, OperatorStatus, PqOperator, SettlementSyncStatus};
    use deccp_core::{AuthorityMember, ClearingLeg, NettingMode, NettingProposal, QuorumApproval};
    use deccp_evm_settlement::{
        abi::{topic_cycle_settled, topic_erc20_transfer, word_address, word_u128, word_u64},
        rpc::{EvmBlockHeader, EvmLog, EvmRpcEndpoint, EvmTxReceipt, MultiRpcQuorumClient},
        EvmAddress, EvmFinalityPolicy, EvmSettlementError, ParticipantSettlementEndpoint,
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

    fn make_pq_key(
        participant: &str,
        key_id: &str,
        purpose: KeyPurpose,
        s: &HybridSigner,
        now: u64,
    ) -> KeyRecord {
        KeyRecord {
            participant_id: ParticipantId::new(participant).unwrap(),
            key_id: KeyId::new(key_id).unwrap(),
            suite: Suite::new(SuiteId::Ed25519MlDsa65),
            key_version: 1,
            purpose,
            public_key: s.public_key(),
            not_before: 1,
            not_after: now + 100_000,
            revoked_at: None,
            rotation_proof: None,
            dekyx_binding: None,
        }
    }

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        std::env::temp_dir().join(format!(
            "aethel-evm-rail-host-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ))
    }

    struct StaticRpc {
        chain_id: u64,
        latest: EvmBlockHeader,
        finalized: EvmBlockHeader,
        blocks: BTreeMap<u64, EvmBlockHeader>,
        receipts: BTreeMap<[u8; 32], EvmTxReceipt>,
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
            Ok(self.receipts.get(&tx_hash).cloned())
        }
    }

    #[test]
    fn host_recovers_pending_evm_settlement_across_crash_and_reconciles_book() {
        let dir = temp_dir();
        let now = 1_700_000_000u64;
        let spec = StablecoinAssetSpec::ethereum_mainnet_usdc(addr(0x99));
        let rail_id = spec.rail_id().unwrap();
        let asset_id = spec.asset_id().unwrap();
        let gov_signer = HybridSigner::generate().unwrap();
        let authorities = AuthoritySet {
            epoch: 1,
            threshold: 1,
            members: vec![AuthorityMember {
                member_id: id(1),
                key: make_pq_key("gov", "gov-k1", KeyPurpose::Governance, &gov_signer, now),
            }],
        };

        let payer_id = id(11);
        let payee_id = id(12);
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
                make_pq_key("payer", "payer-key", KeyPurpose::Attestation, &p1_s, now),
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
                make_pq_key("payee", "payee-key", KeyPurpose::Attestation, &p2_s, now),
                &p2_s,
            )
            .unwrap(),
        );

        let amount = 500_000_000u128;
        let proposal = NettingProposal {
            cycle_id: id(40),
            mode: NettingMode::NetNet,
            obligation_root: id(41),
            legs: vec![ClearingLeg {
                payer_id,
                payee_id,
                asset_id,
                amount,
                instruction_context_digest: id(42),
            }],
            risk_debits: BTreeMap::new(),
            proposal_digest: id(43),
        };
        let approval = QuorumApproval::sign(
            &authorities,
            proposal.proposal_digest,
            &[(id(1), &gov_signer)],
        )
        .unwrap();
        let plan = StablecoinSettlementPlan::from_netting_proposal(
            id(70),
            spec.clone(),
            &proposal,
            id(44),
            &authorities,
            approval,
            &endpoints,
            now + 1_000,
            now,
        )
        .unwrap();

        let tx_hash = id(0xA1);
        let block_hash = id(0xB1);
        let block_number = 100u64;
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
        let mut blocks = BTreeMap::new();
        blocks.insert(
            block_number,
            EvmBlockHeader {
                number: block_number,
                hash: block_hash,
                timestamp: now + 10,
            },
        );
        let mut receipts = BTreeMap::new();
        receipts.insert(tx_hash, receipt);
        let rpc = StaticRpc {
            chain_id: spec.chain_id,
            latest: EvmBlockHeader {
                number: block_number + 10,
                hash: id(0xFF),
                timestamp: now + 100,
            },
            finalized: EvmBlockHeader {
                number: block_number + 5,
                hash: id(0xFE),
                timestamp: now + 50,
            },
            blocks,
            receipts,
        };
        let quorum = MultiRpcQuorumClient::new(vec![Box::new(rpc)], 1).unwrap();
        let verifier = EvmFinalityVerifier::new(quorum, EvmFinalityPolicy::production_finalized(3));

        let op_signer = HybridSigner::generate().unwrap();
        let op_id = id(200);
        let mut host =
            EvmRailHostCoordinator::initialize(&dir, spec.clone(), &authorities, &verifier)
                .unwrap();
        host.register_operator(RegisterPqOperator {
            operation_id: id(201),
            operator: PqOperator {
                operator_id: op_id,
                key: make_pq_key("rail-op", "op-k1", KeyPurpose::Attestation, &op_signer, now),
                valid_from: 1,
                valid_until: now + 100_000,
                status: OperatorStatus::Active,
            },
        })
        .unwrap();

        // Build minimal canonical AethelBook with stream + series.
        let mut book = AethelBook::default();
        let att_key = SigningKey::from_bytes(&id(101));
        book.register_provider(
            RegisterProvider {
                operation_id: id(11),
                provider: ProviderDefinition {
                    provider_id: id(1),
                    participant_id: id(41),
                    capabilities: [ProviderCapability::StreamAttestor].into_iter().collect(),
                    public_key: att_key.verifying_key().to_bytes(),
                    artifact_key: provider_fixture::ed25519_key_record(&att_key, 1),
                    policy_registry_digest: id(81),
                    guarantee_authority: None,
                    valid_from: 1,
                    valid_until: now + 100_000,
                    sequence: 0,
                    status: ProviderStatus::Active,
                    retired_keys: Vec::new(),
                },
            },
            10,
        )
        .unwrap();
        let mut reg_stream = RegisterStream {
            operation_id: id(29),
            attestor_provider_id: id(1),
            state: StreamState {
                stream_id: id(20),
                kind_digest: id(0x1d),
                payer_commitment: id(21),
                payee_commitment: id(22),
                settlement_asset_id: asset_id,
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
        aethel_provider_sdk::sign_artifact(
            &mut reg_stream,
            &provider_fixture::ed25519_signer(&att_key),
            &provider_fixture::ed25519_key_record(&att_key, 1),
        )
        .unwrap();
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
                        requires_credit_decision: false,
                        requires_guarantee: false,
                        requires_funding_reservation: false,
                        requires_confidential_subject: false,
                        subject_kind: SubjectKind::LegalEntity,
                        required_qualifications: Vec::new(),
                        accepted_issuer_namespace_digest: None,
                        accepted_stream_kind: None,
                        allow_secondary_transfer: true,
                        eligibility_policy_digest: id(37),
                        claim_policy_digest: id(38),
                    },
                    valid_from: 1,
                    maturity: now + 10_000,
                    sequence: 0,
                    status: ReceivableStatus::Active,
                },
            },
            100,
        )
        .unwrap();

        let verified = verifier
            .verify_plan_settlement(&authorities, &plan, tx_hash, now + 60)
            .unwrap();
        let mut att = EvmActionAttestation {
            attestation_id: id(204),
            operator_id: op_id,
            rail_id: host.rail().rail_id(),
            instruction_digest: plan.plan_digest().unwrap(),
            evm_receipt_digest: verified.receipt.receipt_digest,
            proof_digest: Some(plan.pqc_conservation_digest),
            action: EvmSettledAction::Issue {
                issuance_id: id(91),
                request_id: id(50),
                series_id: id(34),
                receivable_reference: id(92),
                face_value_commitment: id(94),
                owner_commitment: id(93),
                reservation_id: None,
            },
            settled_at: now + 30,
            signature: HybridSignature {
                classical: Vec::new(),
                pq: Vec::new(),
            },
        };
        sign::action(&mut att, &op_signer).unwrap();

        // Persist initial AethelBook to disk so every restart reloads from disk.
        let book_path = dir.join("aethel-book.json");
        let save_book = |b: &AethelBook| -> Result<(), String> {
            fs::write(
                &book_path,
                serde_json::to_vec(b).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())
        };
        let load_book =
            || -> AethelBook { serde_json::from_slice(&fs::read(&book_path).unwrap()).unwrap() };
        save_book(&book).unwrap();

        // Phase 1: apply EVM settlement on rail and persist, then simulate crash BEFORE book commit!
        let applied = host
            .apply_onchain_settlement(&plan, tx_hash, att.clone(), now + 60)
            .unwrap();
        let digest = applied.receipt.receipt_digest;
        assert_eq!(
            host.rail().sync_status(&digest),
            Some(SettlementSyncStatus::AppliedToRailPendingBook)
        );
        drop(host);
        drop(book);

        // Phase 2: restart host AND reload persisted book from disk; pending reconciliation detected.
        let mut book = load_book();
        let mut recovered = EvmRailHostCoordinator::open(&dir, &authorities, &verifier).unwrap();
        let report_before = recovered
            .reconcile_pending_against_book(&book, now + 61)
            .unwrap();
        assert!(report_before.reconciled.is_empty());
        assert_eq!(report_before.still_pending.len(), 1);
        assert_eq!(report_before.still_pending[0].0, digest);

        // Phase 3: if persisting AethelBook fails, BOTH book and rail MUST stay untouched
        // (rail MUST NOT advance to ReconciledWithBook!).
        let issuance = ReceivableIssuance {
            operation_id: id(90),
            issuance_id: id(91),
            request_id: id(50),
            series_id: id(34),
            receivable_reference: id(92),
            owner_commitment: id(93),
            face_value_commitment: id(94),
            before_stream_state_version: 1,
            before_stream_state_root: book.stream(&id(20)).unwrap().state.root().unwrap(),
            after_pledged_commitment: id(96),
            allocation_nullifier: id(97),
            credit_decision_id: None,
            guarantee_id: None,
            funding_quote_id: None,
            evidence: att.evidence().unwrap(),
            issued_at: now + 60,
        };
        let witness = EvmStablecoinWitness::OnChain {
            plan: Box::new(plan),
            tx_hash,
            attestation: att,
        };
        assert!(recovered
            .commit_issuance(&mut book, issuance.clone(), &witness, now + 60, |_| Err(
                "simulated book persistence crash".into()
            ))
            .is_err());
        assert!(book.issuances.is_empty());
        assert_eq!(
            recovered.rail().sync_status(&digest),
            Some(SettlementSyncStatus::AppliedToRailPendingBook)
        );

        // Phase 4: commit issuance and persist book FIRST, then simulate crash BEFORE rail
        // reconciliation by calling book + save_book directly, then restarting both.
        book.issue_receivable(recovered.rail(), issuance, &witness, now + 60)
            .unwrap();
        save_book(&book).unwrap();
        drop(recovered);
        drop(book);

        let book = load_book();
        let mut restarted = EvmRailHostCoordinator::open(&dir, &authorities, &verifier).unwrap();
        let report_after = restarted
            .reconcile_pending_against_book(&book, now + 62)
            .unwrap();
        assert_eq!(report_after.reconciled, vec![digest]);
        assert!(report_after.still_pending.is_empty());

        // Restart once more and verify persisted state has zero pending reconciliations.
        drop(restarted);
        let final_host = EvmRailHostCoordinator::open(&dir, &authorities, &verifier).unwrap();
        assert!(final_host.rail().pending_book_reconciliations().is_empty());
        assert!(matches!(
            final_host.rail().sync_status(&digest),
            Some(SettlementSyncStatus::ReconciledWithBook { .. })
        ));
        let _ = fs::remove_dir_all(dir);
    }
}
