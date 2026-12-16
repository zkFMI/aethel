//! Thin operator entrypoint for the same participant outbox used by integrations.
use std::{env, fs, time::Duration};

use aethel_defmi_host::outbox::{Delivery, Network, Outbox, Record};
use defmi::avalanche::AvalancheRpcClient;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    method: String,
    params: Value,
}

fn run(args: &[String]) -> Result<Record, String> {
    let command = args.first().map(String::as_str).unwrap_or("");
    if command == "show" && args.len() == 3 {
        return Outbox::open_existing(&args[1])?.get(&args[2]);
    }
    let allow_local = args.len() == 5 && args[4] == "--allow-local-http";
    if !matches!(command, "enqueue" | "send" | "reconcile" | "retry-rejected")
        || (args.len() != 4 && !allow_local)
    {
        return Err("usage: aethel-outbox show DIRECTORY TX_ID | enqueue DIRECTORY ENDPOINT COMMAND_JSON [--allow-local-http] | send|reconcile|retry-rejected DIRECTORY ENDPOINT TX_ID [--allow-local-http]".into());
    }
    let client = AvalancheRpcClient::new(&args[2], Duration::from_secs(30), allow_local)?;
    match args[0].as_str() {
        "enqueue" => {
            let command: Command =
                serde_json::from_slice(&fs::read(&args[3]).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let network = Network::read(&client)?;
            Outbox::open(&args[1])?.enqueue(network, &command.method, command.params)
        }
        "send" | "reconcile" => {
            Outbox::open_existing(&args[1])?.reconcile(&client, &args[3], args[0] == "send")
        }
        "retry-rejected" => Outbox::open_existing(&args[1])?.retry_rejected(&client, &args[3]),
        _ => Err("unknown command".into()),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(record) => {
            // Signed command payloads stay in the private store, not terminal logs.
            println!(
                "{}",
                serde_json::json!({"txID": record.tx_id, "network": record.network, "delivery": record.delivery,
                    "submissionAttempts": record.submission_attempts, "lastRejection": record.last_rejection})
            );
            if matches!(args[0].as_str(), "send" | "reconcile" | "retry-rejected") {
                let code = match &record.delivery {
                    Delivery::Observed { receipt } if receipt["status"] == "accepted" => 0,
                    Delivery::Observed { receipt } if receipt["status"] == "rejected" => 3,
                    _ => 2,
                };
                std::process::exit(code);
            }
        }
        Err(error) => {
            eprintln!("aethel-outbox: {error}");
            std::process::exit(1);
        }
    }
}
