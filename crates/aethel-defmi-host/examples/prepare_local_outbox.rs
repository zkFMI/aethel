//! Acceptance setup for an isolated, local Avalanche network (network ID 1337).
//! Generates fresh hybrid keys; no external provider or real legal identity is claimed.
use aethel_core::{ProviderCapability, ProviderDefinition, ProviderStatus, RegisterProvider};
use aethel_defmi_host::outbox::{Network, Outbox};
use aethel_provider_sdk::ArtifactKey;
use defmi::{
    avalanche::AvalancheRpcClient,
    facility::{QuorumApproval, QuorumAuthorizer},
    governance::GovernanceSigner,
    participant::{
        ParticipantKeys, ParticipantRecord, ParticipantRole, ParticipantStatus, PurposeKey,
        RegisterParticipant, RegistryConfiguration,
    },
};
use defmi_avalanche_vm::genesis::{CommitteeMember, Genesis};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env, fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use zkfmi_crypto::{
    hybrid::signature::HybridSigner,
    key::{KeyId, KeyPurpose, KeyRecord, ParticipantId},
    traits::Signer,
};

fn approval_json(approval: &QuorumApproval) -> Value {
    json!({"statement":hex::encode(approval.statement), "signerEpoch":approval.signer_epoch,
        "suite":approval.suite, "committeeDigest":hex::encode(approval.committee_digest),
        "domain":approval.domain, "beforeRoot":hex::encode(approval.before_root),
        "approvals":approval.approvals.iter().map(|s| json!({"nodeID":s.node_id,"signature":hex::encode(&s.signature)})).collect::<Vec<_>>()})
}

fn root(client: &AvalancheRpcClient) -> Result<[u8; 32], String> {
    hex::decode(
        client.call("defmivm.stateRoot", json!({}))?["stateRoot"]
            .as_str()
            .ok_or("missing root")?,
    )
    .map_err(|e| e.to_string())?
    .try_into()
    .map_err(|_| "invalid root".into())
}

fn wait(client: &AvalancheRpcClient, tx: &str) -> Result<(), String> {
    let start = Instant::now();
    loop {
        let result = client.call("defmivm.txStatus", json!({"txID":tx}))?;
        match result["status"].as_str() {
            Some("accepted") => return Ok(()),
            Some("rejected") => return Err(result.to_string()),
            _ if start.elapsed() < Duration::from_secs(120) => {
                thread::sleep(Duration::from_millis(250))
            }
            _ => return Err("acceptance timeout".into()),
        }
    }
}

fn purpose() -> Result<(PurposeKey, HybridSigner), String> {
    let signer = HybridSigner::generate().map_err(|e| e.to_string())?;
    let key = signer.public_key();
    Ok((
        PurposeKey {
            public_key: key[..32].try_into().unwrap(),
            pq_public_key: key[32..].to_vec(),
            epoch: 1,
        },
        signer,
    ))
}

fn run(directory: &Path) -> Result<(), String> {
    fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    let keys: BTreeMap<_, _> = (0..3)
        .map(|i| {
            let name = format!("local-{i}");
            GovernanceSigner::generate(&name, 0, 4_000_000_000).map(|key| (name, key))
        })
        .collect::<Result<_, _>>()?;
    let genesis = Genesis {
        timestamp: 1,
        epoch: 1,
        threshold: 2,
        members: keys
            .iter()
            .map(|(node, key)| CommitteeMember {
                node_id: node.clone(),
                key: key.verifying_key(),
            })
            .collect(),
        deployment_crypto_policy: None,
    };
    fs::write(directory.join("genesis.bin"), genesis.encode()?).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let endpoint = directory.join("endpoint.txt");
    while !endpoint.exists() {
        if start.elapsed() > Duration::from_secs(360) {
            return Err("local network endpoint was not supplied".into());
        }
        thread::sleep(Duration::from_millis(200));
    }
    let endpoint = fs::read_to_string(endpoint).map_err(|e| e.to_string())?;
    let client = AvalancheRpcClient::new(endpoint.trim(), Duration::from_secs(30), true)?;
    let network = Network::read(&client)?;
    if network.network_id != 1337 {
        return Err("local acceptance requires network 1337".into());
    }
    let authority = QuorumAuthorizer::new(
        keys.iter()
            .map(|(n, k)| (n.clone(), k.verifying_key()))
            .collect(),
        2,
        1,
        &network.chain_id,
    )?;
    let config = RegistryConfiguration {
        operation_id: [1; 32],
        domain_id: [2; 32],
        template_digest: [3; 32],
        schema_digest: [4; 32],
        template_version: 1,
    };
    let before = root(&client)?;
    let approval = authority.approve(
        config.statement().map_err(|e| e.to_string())?,
        before,
        &keys,
    )?;
    let tx = client.issue_participant_registry(&config, &approval, before)?;
    wait(&client, &tx)?;
    let (admin, _admin_signer) = purpose()?;
    let (settlement, _settlement_signer) = purpose()?;
    let (quote, quote_signer) = purpose()?;
    let (mpc_input, _mpc_signer) = purpose()?;
    let (emergency, _emergency_signer) = purpose()?;
    let registration = RegisterParticipant {
        operation_id: [5; 32],
        participant: ParticipantRecord {
            participant_id: [6; 32],
            legal_entity_credential_commitment: [7; 32],
            credential_issuer_id: [8; 32],
            credential_scheme_digest: [9; 32],
            jurisdiction: "LOCAL-ACCEPTANCE".into(),
            roles: [ParticipantRole::StreamAttestor].into_iter().collect(),
            keys: ParticipantKeys {
                admin,
                settlement,
                quote: quote.clone(),
                mpc_input,
                emergency,
            },
            policy_digest: [10; 32],
            valid_from: 1,
            valid_until: 4_000_000_000,
            sequence: 0,
            status: ParticipantStatus::Active,
        },
    };
    let before = root(&client)?;
    let approval = authority.approve(
        registration.statement().map_err(|e| e.to_string())?,
        before,
        &keys,
    )?;
    let tx = client.issue_participant(&registration, &approval, before)?;
    wait(&client, &tx)?;
    let provider = RegisterProvider {
        operation_id: [11; 32],
        provider: ProviderDefinition {
            provider_id: [12; 32],
            participant_id: [6; 32],
            capabilities: [ProviderCapability::StreamAttestor].into_iter().collect(),
            public_key: quote.public_key,
            artifact_key: ArtifactKey::Hybrid(KeyRecord {
                participant_id: ParticipantId::new(hex::encode([6; 32]))
                    .map_err(|e| e.to_string())?,
                key_id: KeyId::new("local-outbox-provider").map_err(|e| e.to_string())?,
                key_version: 1,
                suite: quote_signer.suite(),
                purpose: KeyPurpose::Attestation,
                public_key: quote_signer.public_key(),
                not_before: 1,
                not_after: 4_000_000_000,
                revoked_at: None,
                rotation_proof: None,
                dekyx_binding: None,
            }),
            policy_registry_digest: [13; 32],
            guarantee_authority: None,
            valid_from: 1,
            valid_until: 4_000_000_000,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: vec![],
        },
    };
    let before = root(&client)?;
    let statement = provider.statement().map_err(|e| e.to_string())?;
    let approval = authority.approve(statement, before, &keys)?;
    // Application domain_field accepts the domain's serde representation. Unlike
    // base RPC DTOs it does not require converting byte arrays to hex strings.
    let params = json!({"request":provider,"approval":approval_json(&approval),"expectedBeforeRoot":hex::encode(before)});
    let outbox = Outbox::open(directory.join("outbox"))?;
    let record = outbox.enqueue(network, "defmivm.issueAethelProvider", params)?;
    fs::write(directory.join("ready.json"),serde_json::to_vec(&json!({"txID":record.tx_id,"beforeRoot":hex::encode(before),"statement":hex::encode(statement)})).unwrap()).map_err(|e|e.to_string())?;
    Ok(())
}

fn main() {
    let args: Vec<_> = env::args().collect();
    if args.len() != 2 {
        eprintln!("usage: prepare_local_outbox LOCAL_RUN_DIRECTORY");
        std::process::exit(2);
    }
    if let Err(e) = run(Path::new(&args[1])) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
