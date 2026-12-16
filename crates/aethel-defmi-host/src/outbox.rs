//! Participant-local durable delivery of already authorized transactions.
//!
//! A transport acknowledgement is not settlement. Recovery queries the exact
//! canonical transaction ID before resending the same signed bytes. This store
//! contains commands/receipts, never an alternative authoritative asset ledger.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use defmi::avalanche::{AcceptedTransition, AvalancheRpcClient};
use defmi_avalanche_vm::{id::Id, transaction::TransactionEnvelope};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Network {
    #[serde(rename = "networkID")]
    pub network_id: u32,
    #[serde(rename = "subnetID")]
    pub subnet_id: String,
    #[serde(rename = "chainID")]
    pub chain_id: String,
}

impl Network {
    pub fn read(client: &AvalancheRpcClient) -> Result<Self, String> {
        let network: Self = serde_json::from_value(client.call("defmivm.network", json!({}))?)
            .map_err(|error| error.to_string())?;
        network.validate()?;
        Ok(network)
    }

    fn validate(&self) -> Result<(), String> {
        self.subnet_id.parse::<Id>()?;
        self.chain_id.parse::<Id>()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Delivery {
    Queued,
    /// Written and fsynced before the request can leave the process.
    Submitted,
    Observed {
        receipt: Value,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub version: u32,
    pub network: Network,
    pub tx_id: String,
    /// Canonical VM encoding, including the original approvals and parent root.
    pub transaction: String,
    pub delivery: Delivery,
    pub submission_attempts: u64,
    pub last_rejection: Option<Value>,
}

impl Record {
    fn envelope(&self) -> Result<TransactionEnvelope, String> {
        if self.version != 1 {
            return Err("unsupported outbox record version".into());
        }
        self.network.validate()?;
        let envelope = TransactionEnvelope::decode(self.transaction.as_bytes())?;
        if envelope.id()?.to_string() != self.tx_id {
            return Err("outbox transaction ID does not match canonical bytes".into());
        }
        expectations(&envelope)?;
        if let Some(rejection) = &self.last_rejection {
            self.check_receipt(rejection)?;
            if rejection["status"] != "rejected" {
                return Err("saved rejection is not a rejected observation".into());
            }
        }
        if let Delivery::Observed { receipt } = &self.delivery {
            self.check_receipt(receipt)?;
        }
        Ok(envelope)
    }

    fn check_receipt(&self, value: &Value) -> Result<(), String> {
        if value.get("txID").and_then(Value::as_str) != Some(self.tx_id.as_str()) {
            return Err("receipt transaction ID does not match the saved command".into());
        }
        match value.get("status").and_then(Value::as_str) {
            Some("accepted") => {
                if value.get("receiptAvailable").and_then(Value::as_bool) == Some(false) {
                    return Ok(());
                }
                let receipt = AcceptedTransition::parse(value)?;
                receipt.block_id.parse::<Id>()?;
                let envelope = TransactionEnvelope::decode(self.transaction.as_bytes())?;
                let (statement, before_root) = expectations(&envelope)?;
                if receipt.height == 0
                    || receipt.statement != statement
                    || receipt.before_root != before_root
                {
                    return Err("accepted receipt does not match the authorized transition".into());
                }
                Ok(())
            }
            Some("unknown" | "pending" | "processing") => Ok(()),
            Some("rejected") if value.get("reason").and_then(Value::as_str).is_some() => Ok(()),
            _ => Err("unrecognized or malformed transaction status".into()),
        }
    }
}

fn digest(value: &Value, field: &str) -> Result<[u8; 32], String> {
    hex::decode(
        value
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("authorized command requires a hexadecimal {field}"))?,
    )
    .map_err(|error| error.to_string())?
    .try_into()
    .map_err(|_| format!("{field} must contain 32 bytes"))
}

fn expectations(envelope: &TransactionEnvelope) -> Result<([u8; 32], [u8; 32]), String> {
    let params = if envelope.method == "defmivm.issueApplication" {
        if envelope.params.get("application").and_then(Value::as_str) != Some(crate::APPLICATION_ID)
            || !crate::METHODS.contains(
                &envelope
                    .params
                    .get("method")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            )
        {
            return Err("outbox only supports the Aethel application".into());
        }
        &envelope.params["params"]
    } else {
        &envelope.params
    };
    let before_root = digest(params, "expectedBeforeRoot")?;
    let approval = &params["approval"];
    if digest(approval, "beforeRoot")? != before_root {
        return Err("approval and command parent roots differ".into());
    }
    Ok((digest(approval, "statement")?, before_root))
}

/// Single-writer participant store. OS advisory locking releases on process
/// death; fsync + same-directory rename makes the last durable record recoverable.
pub struct Outbox {
    directory: PathBuf,
    _lock: File,
}

impl Outbox {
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
            return Err("outbox must be a private directory (mode 0700)".into());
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
            .map_err(|error| format!("outbox is already in use: {error}"))?;
        Ok(Self {
            directory: directory.to_path_buf(),
            _lock: lock,
        })
    }

    pub fn enqueue(&self, network: Network, method: &str, params: Value) -> Result<Record, String> {
        let bytes = crate::transaction::TransactionEnvelope::new(method, params)?.encode()?;
        let envelope = TransactionEnvelope::decode(&bytes)?;
        let record = Record {
            version: 1,
            network,
            tx_id: envelope.id()?.to_string(),
            transaction: String::from_utf8(bytes).map_err(|error| error.to_string())?,
            delivery: Delivery::Queued,
            submission_attempts: 0,
            last_rejection: None,
        };
        record.envelope()?;
        let path = self.path(&record.tx_id)?;
        if path.try_exists().map_err(|error| error.to_string())? {
            let old = self.get(&record.tx_id)?;
            if old.network != record.network || old.transaction != record.transaction {
                return Err("transaction is already bound to another network or command".into());
            }
            return Ok(old);
        }
        self.save(&record)?;
        Ok(record)
    }

    pub fn get(&self, tx_id: &str) -> Result<Record, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.path(tx_id)?)
            .map_err(|error| error.to_string())?;
        let mut bytes = Vec::new();
        file.take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("outbox record exceeds size limit".into());
        }
        let record: Record = serde_json::from_slice(&bytes).map_err(|error| error.to_string())?;
        if record.tx_id != tx_id {
            return Err("outbox filename and transaction ID differ".into());
        }
        record.envelope()?;
        Ok(record)
    }

    /// Query first. Only an unknown, nonterminal command may be sent, and only
    /// when requested. No new operation ID, root, signature or payment is made.
    pub fn reconcile(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
        send_unknown: bool,
    ) -> Result<Record, String> {
        self.reconcile_with_policy(client, tx_id, send_unknown, false)
    }

    /// Explicit operator retry of a node-local rejection. The chain still
    /// verifies the same approval, root and operation; no command is rewritten.
    pub fn retry_rejected(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
    ) -> Result<Record, String> {
        self.reconcile_with_policy(client, tx_id, true, true)
    }

    fn reconcile_with_policy(
        &self,
        client: &AvalancheRpcClient,
        tx_id: &str,
        send_unknown: bool,
        retry_rejected: bool,
    ) -> Result<Record, String> {
        let mut record = self.get(tx_id)?;
        let envelope = record.envelope()?;
        if Network::read(client)? != record.network {
            return Err("RPC endpoint is on a different network, subnet or chain".into());
        }
        let receipt = client.call("defmivm.txStatus", json!({"txID": tx_id}))?;
        record.check_receipt(&receipt)?;
        let status = receipt["status"]
            .as_str()
            .ok_or("missing validated transaction status")?;
        let new_without_receipt =
            status == "accepted" && receipt.get("receiptAvailable") == Some(&Value::Bool(false));
        let mut preserve_previous_full_receipt = false;
        if let Delivery::Observed { receipt: previous } = &record.delivery {
            if previous["status"] == "accepted" {
                let prev_without_receipt =
                    previous.get("receiptAvailable") == Some(&Value::Bool(false));
                if status != "accepted" {
                    return Err(
                        "endpoint contradicts a previously accepted receipt; no resend performed"
                            .into(),
                    );
                }
                if !prev_without_receipt && new_without_receipt {
                    // Do not downgrade a previously verified archival receipt to a pruned response.
                    preserve_previous_full_receipt = true;
                } else if !prev_without_receipt && !new_without_receipt {
                    // Compare semantic AcceptedTransition fields rather than raw JSON so
                    // VM upgrades that add `"receiptAvailable": true` do not trigger false
                    // contradictions against receipts persisted by older VM versions.
                    let prev_parsed = AcceptedTransition::parse(previous)?;
                    let new_parsed = AcceptedTransition::parse(&receipt)?;
                    if prev_parsed != new_parsed {
                        return Err(
                            "endpoint contradicts a previously accepted receipt; no resend performed"
                                .into(),
                        );
                    }
                }
            }
        }
        if status == "rejected" {
            record.last_rejection = Some(receipt.clone());
        }
        if !preserve_previous_full_receipt {
            record.delivery = Delivery::Observed {
                receipt: receipt.clone(),
            };
        }
        self.save(&record)?;
        let already_accepted = status == "accepted"
            || matches!(
                &record.delivery,
                Delivery::Observed { receipt } if receipt["status"] == "accepted"
            );
        let may_submit = !already_accepted
            && ((status == "unknown" && send_unknown && record.last_rejection.is_none())
                || (matches!(status, "unknown" | "rejected") && retry_rejected));
        if may_submit {
            record.submission_attempts = record
                .submission_attempts
                .checked_add(1)
                .ok_or("outbox submission attempt counter overflow")?;
            record.delivery = Delivery::Submitted;
            self.save(&record)?;
            let response = client.call(&envelope.method, envelope.params)?;
            if response.get("txID").and_then(Value::as_str) != Some(tx_id) {
                return Err(
                    "submission returned a different transaction ID; reconcile before proceeding"
                        .into(),
                );
            }
            let receipt = client.call("defmivm.txStatus", json!({"txID": tx_id}))?;
            record.check_receipt(&receipt)?;
            if receipt["status"] == "rejected" {
                record.last_rejection = Some(receipt.clone());
            }
            record.delivery = Delivery::Observed { receipt };
            self.save(&record)?;
        }
        Ok(record)
    }

    fn path(&self, tx_id: &str) -> Result<PathBuf, String> {
        let id = tx_id.parse::<Id>()?;
        if id.to_string() != tx_id {
            return Err("noncanonical transaction ID".into());
        }
        Ok(self.directory.join(format!("{tx_id}.json")))
    }

    fn save(&self, record: &Record) -> Result<(), String> {
        record.envelope()?;
        let encoded = serde_json::to_vec(record).map_err(|error| error.to_string())?;
        if encoded.len() > 4 * 1024 * 1024 {
            return Err("outbox record exceeds size limit".into());
        }
        let path = self.path(&record.tx_id)?;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use std::time::Duration;

    fn store() -> (PathBuf, Outbox) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "aethel-outbox-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let outbox = Outbox::open(&path).unwrap();
        (path, outbox)
    }

    fn network() -> Network {
        Network {
            network_id: 1337,
            subnet_id: Id([1; 32]).to_string(),
            chain_id: Id([2; 32]).to_string(),
        }
    }

    fn queue(outbox: &Outbox) -> Record {
        outbox.enqueue(network(), "defmivm.issueAethelProvider", json!({
            "request": {}, "expectedBeforeRoot": hex::encode([3; 32]),
            "approval": {"statement": hex::encode([4; 32]), "beforeRoot": hex::encode([3; 32])}
        })).unwrap()
    }

    fn receipt(record: &Record) -> Value {
        json!({"status": "accepted", "txID": record.tx_id, "blockID": Id([5;32]).to_string(),
            "height": 1, "statement": hex::encode([4;32]), "beforeRoot": hex::encode([3;32]), "afterRoot": hex::encode([6;32])})
    }

    #[test]
    fn locks_recovery_and_tampered_records() {
        let (path, outbox) = store();
        let record = queue(&outbox);
        assert!(Outbox::open(&path).is_err());
        drop(outbox);
        let outbox = Outbox::open(&path).unwrap();
        assert_eq!(outbox.get(&record.tx_id).unwrap(), record);
        let mut damaged = record.clone();
        damaged.transaction = damaged
            .transaction
            .replace(&hex::encode([4; 32]), &hex::encode([7; 32]));
        fs::write(
            outbox.path(&record.tx_id).unwrap(),
            serde_json::to_vec(&damaged).unwrap(),
        )
        .unwrap();
        assert!(outbox.get(&record.tx_id).is_err());
        drop(outbox);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn lost_submit_response_recovers_without_resending() {
        let (path, outbox) = store();
        let record = queue(&outbox);
        let accepted = receipt(&record);
        let tx_id = record.tx_id.clone();
        let sent = Arc::new(Mutex::new(0usize));
        let observed = sent.clone();
        let client = AvalancheRpcClient::with_transport(
            "http://127.0.0.1:1",
            Duration::from_secs(1),
            true,
            move |bytes, _| {
                let request: Value = serde_json::from_slice(bytes).unwrap();
                let mut count = observed.lock().unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "defmivm.network" => serde_json::to_value(network()).unwrap(),
                    "defmivm.txStatus" if *count == 0 => json!({"status":"unknown", "txID":tx_id}),
                    "defmivm.txStatus" => accepted.clone(),
                    "defmivm.issueApplication" => {
                        *count += 1;
                        return Err("response lost after server accepted".into());
                    }
                    _ => panic!("unexpected request"),
                };
                Ok(serde_json::to_vec(&json!({"id":request["id"], "result":result})).unwrap())
            },
        )
        .unwrap();
        assert!(outbox.reconcile(&client, &record.tx_id, true).is_err());
        assert_eq!(
            outbox.get(&record.tx_id).unwrap().delivery,
            Delivery::Submitted
        );
        drop(outbox);
        let outbox = Outbox::open(&path).unwrap();
        let recovered = outbox.reconcile(&client, &record.tx_id, true).unwrap();
        assert!(
            matches!(recovered.delivery, Delivery::Observed { ref receipt } if receipt["status"] == "accepted")
        );
        assert_eq!(*sent.lock().unwrap(), 1);
        drop(outbox);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn mismatched_receipt_cannot_be_saved() {
        let (path, outbox) = store();
        let mut record = queue(&outbox);
        for field in ["statement", "beforeRoot", "txID"] {
            let mut wrong = receipt(&record);
            wrong[field] = Value::String(hex::encode([9; 32]));
            record.delivery = Delivery::Observed { receipt: wrong };
            assert!(outbox.save(&record).is_err());
        }
        assert_eq!(
            outbox.get(&record.tx_id).unwrap().delivery,
            Delivery::Queued
        );
        drop(outbox);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn rejection_requires_explicit_retry_and_keeps_history() {
        let (path, outbox) = store();
        let record = queue(&outbox);
        let accepted = receipt(&record);
        let tx_id = record.tx_id.clone();
        let sent = Arc::new(Mutex::new(0usize));
        let observed = sent.clone();
        let client = AvalancheRpcClient::with_transport("http://127.0.0.1:1", Duration::from_secs(1), true, move |bytes, _| {
            let request: Value = serde_json::from_slice(bytes).unwrap();
            let mut count = observed.lock().unwrap();
            let result = match request["method"].as_str().unwrap() {
                "defmivm.network" => serde_json::to_value(network()).unwrap(),
                "defmivm.txStatus" if *count == 0 => json!({"status":"rejected", "txID":tx_id, "reason":"preferred parent changed"}),
                "defmivm.txStatus" => accepted.clone(),
                "defmivm.issueApplication" => { *count += 1; json!({"txID":tx_id}) },
                _ => panic!("unexpected request"),
            };
            Ok(serde_json::to_vec(&json!({"id":request["id"],"result":result})).unwrap())
        }).unwrap();
        let rejected = outbox.reconcile(&client, &record.tx_id, true).unwrap();
        assert_eq!(rejected.submission_attempts, 0);
        assert!(rejected.last_rejection.is_some());
        drop(outbox);
        let outbox = Outbox::open_existing(&path).unwrap();
        let recovered = outbox.retry_rejected(&client, &record.tx_id).unwrap();
        assert_eq!(recovered.submission_attempts, 1);
        assert_eq!(recovered.last_rejection, rejected.last_rejection);
        assert!(
            matches!(recovered.delivery, Delivery::Observed { ref receipt } if receipt["status"] == "accepted")
        );
        assert_eq!(*sent.lock().unwrap(), 1);
        drop(outbox);
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn accepted_without_receipt_never_reissues_and_upgrades_from_archival_node() {
        let (path, outbox) = store();
        let record = queue(&outbox);
        let full_accepted = receipt(&record);
        let tx_id = record.tx_id.clone();
        let stage = Arc::new(Mutex::new(0usize));
        let sent = Arc::new(Mutex::new(0usize));
        let stage_bg = stage.clone();
        let sent_bg = sent.clone();
        let full_accepted_bg = full_accepted.clone();
        let client = AvalancheRpcClient::with_transport(
            "http://127.0.0.1:1",
            Duration::from_secs(1),
            true,
            move |bytes, _| {
                let request: Value = serde_json::from_slice(bytes).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "defmivm.network" => serde_json::to_value(network()).unwrap(),
                    "defmivm.txStatus" => {
                        let mut step = stage_bg.lock().unwrap();
                        let current = *step;
                        *step += 1;
                        match current {
                            0 => {
                                json!({"status":"accepted", "txID":tx_id, "receiptAvailable":false})
                            }
                            1 => full_accepted_bg.clone(),
                            2 => {
                                json!({"status":"accepted", "txID":tx_id, "receiptAvailable":false})
                            }
                            _ => json!({"status":"unknown", "txID":tx_id}),
                        }
                    }
                    "defmivm.issueApplication" => {
                        *sent_bg.lock().unwrap() += 1;
                        json!({"txID":tx_id})
                    }
                    _ => panic!("unexpected request"),
                };
                Ok(serde_json::to_vec(&json!({"id":request["id"],"result":result})).unwrap())
            },
        )
        .unwrap();

        // 1. Pruned node returns accepted without receipt -> recorded, NEVER submitted.
        let pruned = outbox.reconcile(&client, &record.tx_id, true).unwrap();
        assert_eq!(pruned.submission_attempts, 0);
        assert!(matches!(
            pruned.delivery,
            Delivery::Observed { ref receipt }
                if receipt["status"] == "accepted" && receipt["receiptAvailable"] == false
        ));

        // 2. Archival node supplies full receipt -> upgrades cleanly without resubmitting.
        let upgraded = outbox.reconcile(&client, &record.tx_id, true).unwrap();
        assert_eq!(upgraded.submission_attempts, 0);
        assert!(matches!(
            upgraded.delivery,
            Delivery::Observed { ref receipt }
                if receipt["status"] == "accepted" && receipt.get("blockID").is_some()
        ));

        // 2b. Upgraded VM adding `"receiptAvailable": true` to the exact same
        // accepted transition must NOT trigger a false contradiction.
        let mut with_flag = full_accepted.clone();
        with_flag["receiptAvailable"] = Value::Bool(true);
        let client_upgrade = AvalancheRpcClient::with_transport(
            "http://127.0.0.1:1",
            Duration::from_secs(1),
            true,
            move |bytes, _| {
                let request: Value = serde_json::from_slice(bytes).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "defmivm.network" => serde_json::to_value(network()).unwrap(),
                    "defmivm.txStatus" => with_flag.clone(),
                    _ => panic!("unexpected request"),
                };
                Ok(serde_json::to_vec(&json!({"id":request["id"],"result":result})).unwrap())
            },
        )
        .unwrap();
        let compatible = outbox
            .reconcile(&client_upgrade, &record.tx_id, true)
            .expect("adding receiptAvailable:true must be compatible");
        assert_eq!(compatible.submission_attempts, 0);

        // 3. Subsequent pruned-node reply preserves the richer archival receipt.
        let preserved = outbox.reconcile(&client, &record.tx_id, true).unwrap();
        assert_eq!(preserved.delivery, compatible.delivery);

        // 4. Subsequent unknown reply contradicts accepted state -> fails closed without resend.
        assert!(outbox
            .reconcile(&client, &record.tx_id, true)
            .unwrap_err()
            .contains("contradicts"));
        assert_eq!(*sent.lock().unwrap(), 0);

        drop(outbox);
        fs::remove_dir_all(path).unwrap();
    }
}
