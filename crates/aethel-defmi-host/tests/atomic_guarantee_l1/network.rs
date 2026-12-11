use super::{evidence_dir, rpc, run_dir, submit};
use defmi::avalanche::AvalancheRpcClient;
use defmi::facility::QuorumAuthorizer;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

pub struct Network {
    pub chain: String,
    pub peers: Vec<AvalancheRpcClient>,
    pub keys: BTreeMap<String, defmi::governance::GovernanceSigner>,
    pub authorizer: QuorumAuthorizer,
    pub evidence_dir: PathBuf,
    pub root: Value,
    pub roots: Vec<Value>,
}

impl Network {
    /// The submitter the native note, cash-lock and clearing builders hand
    /// their finished transactions to. An Aethel or DeCCP method goes in
    /// through the application entry, any other through the ledger's own.
    pub fn submit_native(
        &self,
        method: &str,
        params: Value,
        statement: [u8; 32],
    ) -> Result<Value, String> {
        let application =
            method.starts_with("defmivm.issueAethel") || method.starts_with("defmivm.issueDeccp");
        Ok(submit(
            &self.peers[0],
            &self.authorizer,
            &self.keys,
            method,
            params,
            statement,
            application,
        ))
    }
}

pub fn connect() -> Network {
    let run_dir = run_dir();
    let evidence_dir = evidence_dir();
    fs::create_dir_all(&evidence_dir).unwrap();
    let config: Value =
        serde_json::from_slice(&fs::read(run_dir.join("clients.json")).unwrap()).unwrap();
    let chain = config["id"].as_str().unwrap();
    let peers = config["urls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|url| {
            AvalancheRpcClient::new(
                &format!("{}/ext/bc/{chain}", url.as_str().unwrap()),
                Duration::from_secs(15),
                true,
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(peers.len(), 5, "acceptance requires all five validators");
    let client = &peers[0];
    let keys = defmi::governance::public_development_keys().unwrap();
    let authorizer = QuorumAuthorizer::new(
        keys.iter()
            .map(|(name, key)| (name.clone(), key.verifying_key()))
            .collect(),
        3,
        1,
        chain,
    )
    .unwrap();

    let root = rpc(client, "defmivm.stateRoot", json!({}));
    assert!(root["stateRoot"].as_str().is_some());
    let roots = peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
        .collect::<Vec<_>>();
    assert!(
        roots.windows(2).all(|pair| pair[0] == pair[1]),
        "validators disagree on root"
    );
    Network {
        chain: chain.to_string(),
        peers,
        keys,
        authorizer,
        evidence_dir,
        root,
        roots,
    }
}
