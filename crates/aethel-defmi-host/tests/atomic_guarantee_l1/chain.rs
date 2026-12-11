//! Helpers shared by every phase: environment, RPC, quorum submission, wire
//! encoding, committed amounts and the FROST / threshold-range signing
//! fixtures.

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
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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
/// The state root a validator currently answers, as the bytes a quorum
/// approval and an owner's consent are signed over.
pub fn state_root(client: &AvalancheRpcClient) -> [u8; 32] {
    hex::decode(
        rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap()
}

/// An amount the harness holds the opening of. The chain sees only its
/// commitment; sums and differences of openings open the sums and differences
/// of those commitments, which is how the harness predicts a balance.
#[derive(Clone, Copy, Debug)]
pub struct Opened {
    pub value: u64,
    pub blinding: Scalar,
}

impl Opened {
    /// Nothing, as the ledger writes it: the identity point.
    pub const ZERO: Self = Self {
        value: 0,
        blinding: Scalar::ZERO,
    };
    pub fn new(value: u64, blinding: u64) -> Self {
        Self {
            value,
            blinding: Scalar::from(blinding),
        }
    }
    pub fn commitment(&self) -> [u8; 32] {
        Pedersen::new(b"qomm:defmi:v1")
            .commit(&Scalar::from(self.value), &self.blinding)
            .compress()
            .to_bytes()
    }
    pub fn plus(self, other: Self) -> Self {
        Self {
            value: self.value + other.value,
            blinding: self.blinding + other.blinding,
        }
    }
    /// Panics when `other` exceeds `self`: no amount on this ledger is
    /// negative, so a scenario that asks for one is written wrongly.
    pub fn minus(self, other: Self) -> Self {
        Self {
            value: self
                .value
                .checked_sub(other.value)
                .expect("an opened amount cannot go below zero"),
            blinding: self.blinding - other.blinding,
        }
    }
}

/// A cash account as a scenario expects the chain to hold it: how many times
/// it has moved, and what it opens to.
#[derive(Clone, Copy, Debug)]
pub struct Balance {
    pub sequence: u64,
    pub funds: Opened,
}

impl Balance {
    pub fn credited(self, amount: Opened) -> Self {
        Self {
            sequence: self.sequence + 1,
            funds: self.funds.plus(amount),
        }
    }
    pub fn debited(self, amount: Opened) -> Self {
        Self {
            sequence: self.sequence + 1,
            funds: self.funds.minus(amount),
        }
    }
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
    let deadline = Instant::now() + Duration::from_secs(90);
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
        assert!(Instant::now() < deadline, "transaction timeout: {status}");
        std::thread::sleep(Duration::from_millis(200));
    }
}
/// How long every validator is given to refuse a transaction.
///
/// A validator drops a transaction it cannot apply when it is asked to build
/// a block, and avalanchego asks it only in a proposer slot of its own: one
/// validator is drawn at random for each five-second slot after the parent
/// block. With five validators of equal weight, the chance that one of them
/// gets no slot in the t seconds after an offer is at most 5 x 0.8^(t/5): 2%
/// at two minutes, less than one in a billion at ten.
const REFUSAL_WAIT: Duration = Duration::from_secs(600);

/// Wait until every validator has refused the transaction offered at
/// `offered_at`, and return each refusal with `refusedAfterMs`, the time
/// after the offer at which that validator was first seen to refuse. A
/// refusal is the validator's own record and no block carries it; the caller
/// compares state roots for the consensus fact.
pub fn wait_refused(
    peers: &[AvalancheRpcClient],
    issued: &Value,
    offered_at: Instant,
    method: &str,
) -> Vec<Value> {
    let mut refused_after = vec![None; peers.len()];
    loop {
        let mut statuses = peers
            .iter()
            .map(|peer| rpc(peer, "defmivm.txStatus", json!({"txID": issued["txID"]})))
            .collect::<Vec<_>>();
        assert!(
            statuses.iter().all(|status| status["status"] != "accepted"),
            "{method} was accepted: {statuses:?}"
        );
        let elapsed = offered_at.elapsed();
        for (status, after) in statuses.iter_mut().zip(&mut refused_after) {
            if status["status"] == "rejected" {
                let after: &mut Duration = after.get_or_insert(elapsed);
                status["refusedAfterMs"] = json!(after.as_millis() as u64);
            }
        }
        if statuses.iter().all(|status| status["status"] == "rejected") {
            return statuses;
        }
        assert!(
            elapsed < REFUSAL_WAIT,
            "{method} was not refused by every validator: {statuses:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}
/// The state root every validator answers. A block reaches the validators
/// moments apart, so they are asked until they agree; validators that still
/// differ after thirty seconds have diverged, and the run stops.
pub fn settled_root(peers: &[AvalancheRpcClient], when: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let roots = peers
            .iter()
            .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
            .collect::<Vec<_>>();
        if roots.windows(2).all(|pair| pair[0] == pair[1]) {
            return roots[0].clone();
        }
        assert!(
            Instant::now() < deadline,
            "validators disagree on the state root {when}: {roots:?}"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}
/// Offer a transaction the ledger must not apply and require what follows:
/// every validator refuses it for `reason`, and no validator's state root
/// moves. `offer` hands the transaction to one validator and returns what the
/// validator answered, which names the transaction. The result records when
/// the offer was made (`offeredAtMs`, Unix time) and how long each validator
/// took to refuse.
pub fn require_refusal(
    peers: &[AvalancheRpcClient],
    offer: impl FnOnce() -> Value,
    reason: &str,
    what: &str,
) -> Value {
    let before = settled_root(peers, &format!("before {what}"));
    let offered_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let offered_at = Instant::now();
    let offered = offer();
    let refusals = wait_refused(peers, &offered, offered_at, what);
    for refusal in &refusals {
        assert_eq!(
            refusal["reason"], reason,
            "{what} must be refused for that reason: {refusal}"
        );
    }
    assert_eq!(
        before,
        settled_root(peers, &format!("after {what}")),
        "{what} was refused, so it must not change the ledger"
    );
    json!({"txID":offered["txID"],"reason":reason,"offeredAtMs":offered_at_ms,
        "refusedBy":refusals,"stateRoot":before})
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
    let before = state_root(client);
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
