//! Helpers shared by every phase: environment, RPC, quorum submission, wire
//! encoding and the FROST / threshold-range signing fixtures.

use aethel_zkpi::frost;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::scalar::Scalar;
use defmi::avalanche::AvalancheRpcClient;
use defmi::facility::QuorumAuthorizer;
use defmi::participant::PurposeKey;
use defmi::settlement_verifier::SettlementVerifierConfig;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkfmi_zk::pedersen::Pedersen;
use zkpi_proofs::threshold_range::{
    deal_bits, joint_prove_range_from_contributions, ThresholdRangeProof,
};

pub fn run_dir() -> PathBuf {
    env::var_os("RUN_DIR")
        .map(PathBuf::from)
        .expect("RUN_DIR must point to the five-validator network directory")
}
pub fn evidence_dir() -> PathBuf {
    env::var_os("EVIDENCE_DIR")
        .map(PathBuf::from)
        .expect("EVIDENCE_DIR must point to the acceptance evidence directory")
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn id(seed: u8) -> [u8; 32] {
    let mut out = [seed; 32];
    out[24..].copy_from_slice(&now().to_be_bytes());
    out
}
pub fn rpc(client: &AvalancheRpcClient, method: &str, params: Value) -> Value {
    client
        .call(method, params)
        .unwrap_or_else(|error| panic!("{method}: {error}"))
}
pub fn hexify(value: &mut Value) {
    match value {
        Value::Array(items)
            if [32, 64, 1984, 3373].contains(&items.len()) && items.iter().all(Value::is_u64) =>
        {
            *value = Value::String(hex::encode(
                items
                    .iter()
                    .map(|item| item.as_u64().unwrap() as u8)
                    .collect::<Vec<_>>(),
            ));
        }
        Value::Array(items) => items.iter_mut().for_each(hexify),
        Value::Object(items) => items.values_mut().for_each(hexify),
        _ => {}
    }
}
pub fn wire<T: serde::Serialize>(value: &T) -> Value {
    let mut value = serde_json::to_value(value).unwrap();
    hexify(&mut value);
    value
}
pub fn verifier_wire(value: &SettlementVerifierConfig) -> Value {
    json!({
        "venueID": hex::encode(value.venue_id),
        "defmiID": hex::encode(value.defmi_id),
        "epoch": value.epoch,
        "quoteRegistryDigest": hex::encode(value.quote_registry_digest),
        "quoteEligibilityBits": value.quote_eligibility_bits,
        "quoteSpanBits": value.quote_span_bits,
        "amountBits": value.amount_bits,
        "priceBits": value.price_bits,
        "maxHorizon": value.max_horizon,
        "frostPublicPackage": BASE64.encode(&value.frost_public_package),
        "pqCommittee": value.pq_committee,
        "validFrom": value.valid_from,
        "validUntil": value.valid_until,
    })
}
pub fn approval_json(value: &defmi::facility::QuorumApproval) -> Value {
    json!({
        "statement": hex::encode(value.statement), "signerEpoch": value.signer_epoch,
        "suite": value.suite, "committeeDigest": hex::encode(value.committee_digest),
        "domain": value.domain, "beforeRoot": hex::encode(value.before_root),
        "approvals": value.approvals.iter().map(|item| json!({
            "nodeID": item.node_id, "signature": hex::encode(&item.signature),
        })).collect::<Vec<_>>(),
    })
}
pub fn wait_accepted(client: &AvalancheRpcClient, issued: &Value, method: &str) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    loop {
        let status = rpc(
            client,
            "defmivm.txStatus",
            json!({
                "txID": issued["txID"], "includeBlockDetails": true,
            }),
        );
        if status["status"] == "accepted" {
            return status;
        }
        assert_ne!(
            status["status"], "rejected",
            "transaction rejected by {method}: {status}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "transaction timeout: {status}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}
/// Wait until every validator has refused the transaction and return each
/// refusal. A validator drops a transaction it cannot apply when it next
/// builds a block, so a refusal is that validator's own record and no block
/// carries it; the caller compares state roots for the consensus fact.
pub fn wait_refused(peers: &[AvalancheRpcClient], issued: &Value, method: &str) -> Vec<Value> {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let statuses = peers
            .iter()
            .map(|peer| rpc(peer, "defmivm.txStatus", json!({"txID": issued["txID"]})))
            .collect::<Vec<_>>();
        assert!(
            statuses.iter().all(|status| status["status"] != "accepted"),
            "{method} was accepted: {statuses:?}"
        );
        if statuses.iter().all(|status| status["status"] == "rejected") {
            return statuses;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{method} was not refused by every validator: {statuses:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}
pub fn submit(
    client: &AvalancheRpcClient,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    params: Value,
    statement: [u8; 32],
    application: bool,
) -> Value {
    let issued = issue(
        client,
        authorizer,
        signers,
        method,
        params,
        statement,
        application,
    );
    wait_accepted(client, &issued, method)
}
/// Approve `statement` over the current root and hand the transaction to one
/// validator, without waiting for what consensus does with it.
pub fn issue(
    client: &AvalancheRpcClient,
    authorizer: &QuorumAuthorizer,
    signers: &BTreeMap<String, defmi::governance::GovernanceSigner>,
    method: &str,
    mut params: Value,
    statement: [u8; 32],
    application: bool,
) -> Value {
    let before: [u8; 32] = hex::decode(
        rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let quorum = authorizer
        .approve(
            statement,
            before,
            &signers
                .iter()
                .take(3)
                .map(|(id, key)| (id.clone(), key.clone()))
                .collect(),
        )
        .unwrap();
    params["approval"] = approval_json(&quorum);
    params["expectedBeforeRoot"] = json!(hex::encode(before));
    if application {
        rpc(
            client,
            "defmivm.issueApplication",
            json!({"application":"aethel.v1", "method":method, "params":params}),
        )
    } else {
        rpc(client, method, params)
    }
}
pub fn purpose_key(seed: u8) -> (PurposeKey, ed25519_dalek::SigningKey) {
    let signer = ed25519_dalek::SigningKey::from_bytes(&id(seed));
    let pq = zkfmi_crypto::test_support::entity_pq_signer(&signer.to_bytes());
    let public = zkfmi_crypto::traits::Signer::public_key(&pq);
    (
        PurposeKey {
            public_key: signer.verifying_key().to_bytes(),
            pq_public_key: public,
            epoch: 1,
        },
        signer,
    )
}
pub fn frost_key_packages(
    shares: BTreeMap<frost::Identifier, frost::keys::SecretShare>,
) -> BTreeMap<frost::Identifier, frost::keys::KeyPackage> {
    shares
        .into_iter()
        .map(|(identifier, share)| {
            (
                identifier,
                frost::keys::KeyPackage::try_from(share).unwrap(),
            )
        })
        .collect()
}
pub fn frost_sign(
    keys: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public: &frost::keys::PublicKeyPackage,
    message: &[u8],
) -> frost::Signature {
    let selected = keys.keys().take(3).copied().collect::<Vec<_>>();
    let mut nonces = BTreeMap::new();
    let commitments = selected
        .iter()
        .map(|identifier| {
            let (nonce, commitment) =
                frost::round1::commit(keys[identifier].signing_share(), &mut OsRng);
            nonces.insert(*identifier, nonce);
            (*identifier, commitment)
        })
        .collect();
    let package = frost::SigningPackage::new(commitments, message);
    let signature_shares = selected
        .iter()
        .map(|identifier| {
            (
                *identifier,
                frost::round2::sign(&package, &nonces[identifier], &keys[identifier]).unwrap(),
            )
        })
        .collect();
    frost::aggregate(&package, &signature_shares, public).unwrap()
}

pub fn threshold_range(
    key: &Pedersen,
    value: u64,
    blinding: Scalar,
    bits: usize,
    context: &[u8],
) -> ThresholdRangeProof {
    let parties = [1_usize, 2, 3, 4, 5, 6, 7];
    let dealt = deal_bits(key, value, &blinding, bits, &parties, 2, &mut OsRng).unwrap();
    let quorum = [1_usize, 4, 7];
    let contributions = quorum
        .iter()
        .map(|party| dealt.node_contribution(*party).unwrap())
        .collect::<Vec<_>>();
    joint_prove_range_from_contributions(key, &contributions, &quorum, context, &mut OsRng)
        .unwrap()
        .0
}
