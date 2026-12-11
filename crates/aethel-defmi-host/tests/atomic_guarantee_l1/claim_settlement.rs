//! Submitting a prepared guarantee claim and reading it back: `settle`
//! submits the claim and checks the cash it moved on every validator, and
//! `observe` requires that the cash draw, the native notes, the clearing hold
//! and the servicing book all record it in the block that accepted it.

use super::claim::{ClaimInputs, PreparedClaim};
use super::network::Network;
use super::{rpc, settled_root, state_root, wait_accepted, Balance, Opened};
use aethel_core::GuaranteeCommitment;
use aethel_defmi_host::collateral::FundedGuarantee;
use curve25519_dalek::ristretto::CompressedRistretto;
use defmi::{
    avalanche::AvalancheRpcClient,
    notes::{note_nullifier, Note, NoteLedger, Wallet},
};
use serde_json::{json, Value};
use zkfmi_zk::pedersen::Pedersen;

/// The ledger's answer to a claim whose assessment no longer describes the
/// installment: a payment or a recovery has been recorded since the shortfall
/// was proven.
pub(super) const STALE_SHORTFALL_REFUSAL: &str =
    "repayment state has changed since the shortfall was proven";

/// The accounts a claim moves cash between, as the scenario expects them to
/// stand just before it.
pub(super) struct ClaimCash {
    pub source_handle: [u8; 32],
    pub source: Balance,
    pub recipient_handle: [u8; 32],
    pub recipient: Balance,
}

pub(super) struct Settled {
    /// The accepted transaction, with its block.
    pub tx: Value,
    /// The exact signed envelope that was accepted.
    pub envelope: Value,
    pub root_before: Value,
    pub root_after: Value,
    pub escrow_handle: [u8; 32],
    pub accounts_before: Value,
    pub accounts_after: Value,
    pub source_after: Balance,
    pub recipient_after: Balance,
}

/// Submit a prepared claim and require the cash movement the rules give it,
/// on every validator: the escrow empties, the account the claim names
/// receives it, and the funding account receives the coverage the claim left.
pub(super) fn settle(
    net: &Network,
    guarantee: &GuaranteeCommitment,
    coverage: Opened,
    prepared: &PreparedClaim,
    cash: &ClaimCash,
) -> Settled {
    let peers = &net.peers;
    let client = &peers[0];
    assert_eq!(peers.len(), 5, "claim acceptance requires five validators");
    let root_before = settled_root(peers, "before the claim");
    let (funding_before, funded_before) = funded_guarantee(client, guarantee.guarantee_id);
    assert_eq!(funding_before["stateRoot"], root_before);
    assert!(
        funded_before.draw.is_none(),
        "guarantee must be funded and undrawn before its claim"
    );
    assert_eq!(
        funded_before.recovery_note, None,
        "no recovery note may exist before the claim"
    );
    let escrow_handle = funded_before.escrow();
    let before =
        |name: &str, handle, expected| require_account(peers, &root_before, name, handle, expected);
    let source_before = before(
        "the funding account before the claim",
        cash.source_handle,
        cash.source,
    );
    let recipient_before = before(
        "the recipient's account before the claim",
        cash.recipient_handle,
        cash.recipient,
    );
    let escrow_before = before(
        "the escrow before the claim",
        escrow_handle,
        Balance {
            sequence: 0,
            funds: coverage,
        },
    );

    let envelope = prepared.envelope(net, state_root(client));
    let tx = wait_accepted(
        client,
        &rpc(client, "defmivm.issueApplication", envelope.clone()),
        "defmivm.issueAethelGuaranteeClaim",
    );
    let root_after = settled_root(peers, "after the claim");
    assert_eq!(root_after, tx["afterRoot"]);
    let source_expected = cash.source.credited(coverage.minus(prepared.amount));
    let recipient_expected = cash.recipient.credited(prepared.amount);
    let after =
        |name: &str, handle, expected| require_account(peers, &root_after, name, handle, expected);
    let source_after = after(
        "the funding account after the claim",
        cash.source_handle,
        source_expected,
    );
    let recipient_after = after(
        "the recipient's account after the claim",
        cash.recipient_handle,
        recipient_expected,
    );
    let escrow_after = after("the escrow after the claim", escrow_handle, EMPTIED_ESCROW);
    Settled {
        tx,
        envelope,
        root_before,
        root_after,
        escrow_handle,
        accounts_before: json!({"source":source_before,"recipient":recipient_before,"escrow":escrow_before}),
        accounts_after: json!({"source":source_after,"recipient":recipient_after,"escrow":escrow_after}),
        source_after: source_expected,
        recipient_after: recipient_expected,
    }
}

/// The three accounts of a settled claim as every validator answers them now.
pub(super) fn accounts_now(net: &Network, cash: &ClaimCash, settled: &Settled) -> Value {
    let read = |handle| account_snapshots(&net.peers, handle);
    json!({"source":read(cash.source_handle),"recipient":read(cash.recipient_handle),"escrow":read(settled.escrow_handle)})
}

pub(super) struct Observed {
    pub recovery_note: Vec<Value>,
    pub retained_note: Vec<Value>,
    pub spent_input: Vec<Value>,
    pub recovered_units: Vec<u64>,
    pub retained_units: Vec<u64>,
    pub cash_draw: Value,
    pub clearing: Value,
    pub funding: Value,
    pub escrow: Value,
    /// The stream's servicing book at the claim's block.
    pub servicing: Value,
}

/// Read a settled claim back and require that the cash draw, the native
/// notes, the clearing hold and the servicing book all record it in the block
/// that accepted it. `recovered` is what the installment has recovered in all
/// once this claim is counted.
pub(super) fn observe(
    args: &ClaimInputs<'_>,
    prepared: &PreparedClaim,
    settled: &Settled,
    recovered: Opened,
) -> Observed {
    let peers = &args.net.peers;
    let client = &peers[0];
    let claim = &prepared.claim;
    let root = settled_root(peers, "when the claim is read back");
    assert_eq!(
        root, settled.root_after,
        "nothing may have changed the ledger since the claim"
    );
    let (snapshot, funded) = funded_guarantee(client, args.guarantee.guarantee_id);
    let servicing = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"servicing","streamID":hex::encode(args.service_terms.stream_id)}),
    );
    for (name, snapshot) in [("funding", &snapshot), ("servicing", &servicing)] {
        assert_eq!(
            snapshot["stateRoot"], root,
            "{name} snapshot must share the claim root"
        );
        assert_eq!(
            snapshot["blockID"], settled.tx["blockID"],
            "{name} snapshot must share the claim block"
        );
        assert_eq!(
            snapshot["acceptedHeight"], settled.tx["height"],
            "{name} snapshot must share the claim height"
        );
    }
    let clearing = snapshot["result"]["clearing"].clone();
    let expected_claim = serde_json::to_value(claim.claim_amount_commitment).unwrap();
    assert_eq!(
        snapshot["result"]["claim"]["paid"], expected_claim,
        "guarantee funding query must record the exact claim commitment"
    );
    let cash_draw = funded
        .draw
        .as_ref()
        .expect("the claim must leave its cash draw on the funded guarantee");
    assert_eq!(
        cash_draw.paid, claim.claim_amount_commitment,
        "facility cash draw must settle the same claim commitment"
    );
    assert_eq!(
        cash_draw.recipient, args.recipient_handle,
        "the draw must be paid to the account the claim names"
    );
    assert_eq!(
        cash_draw.returned,
        args.coverage.minus(prepared.amount).commitment(),
        "the coverage the claim did not draw must be what returned to the funding account"
    );
    assert_eq!(
        cash_draw.statement, prepared.draw_digest,
        "the draw must carry the settlement digest the claim was approved for"
    );
    assert_eq!(
        funded.recovery_slot.one_time, args.recovery_slot.one_time,
        "the funded recovery destination must remain the one authorized before default"
    );
    let outputs = &prepared.settlement.spend.outputs;
    assert_eq!(
        funded.recovery_note,
        Some(outputs[0].note_id),
        "the funded recovery slot must receive the first native output"
    );
    assert_eq!(
        outputs.len(),
        2,
        "claim must create recovery and receivable outputs"
    );
    let recovery_output = &outputs[0];
    let receivable_output = &outputs[1];
    assert_eq!(
        recovery_output.value_commitment,
        claim.claim_amount_commitment
    );
    let recovery_note = note_snapshots(peers, recovery_output.note_id);
    let retained_note = note_snapshots(peers, receivable_output.note_id);
    assert_peers("recovery note", &recovery_note, &root);
    assert_peers("retained receivable note", &retained_note, &root);
    assert_eq!(
        recovery_note[0]["valueCommitment"],
        hex::encode(recovery_output.value_commitment)
    );
    assert_eq!(
        retained_note[0]["valueCommitment"],
        hex::encode(receivable_output.value_commitment)
    );
    // The retained note's blinding is fresh, so its commitment cannot be
    // recomputed from the input. What each side holds is what its own wallet
    // opens from the notes the chain confirmed.
    let holding = &args.holding;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let confirmed_notes = [&recovery_note[0], &retained_note[0]];
    let recovered_units = received_units(args.recovery_wallet, &confirmed_notes, &key);
    let retained_units = received_units(holding.wallet, &confirmed_notes, &key);
    assert_eq!(
        recovered_units,
        vec![prepared.amount.value],
        "the guarantor's recovery wallet must open exactly the drawn amount"
    );
    assert_eq!(
        retained_units,
        vec![holding.opening.value - prepared.amount.value],
        "the holder's wallet must open exactly the receivable the draw left"
    );
    let nullifier = note_nullifier(&holding.opening.serial)
        .compress()
        .to_bytes();
    let spent_input = nullifier_snapshots(peers, nullifier);
    assert_peers("spent receivable nullifier", &spent_input, &root);
    assert!(
        spent_input[0]["spent"].as_bool().unwrap(),
        "input receivable nullifier must be spent"
    );
    assert_eq!(
        clearing["status"], "consumed",
        "clearing hold must be consumed in the claim transaction"
    );
    assert_eq!(
        servicing["result"]["book"]["cursors"][0]["recovered"],
        serde_json::to_value(recovered.commitment()).unwrap(),
        "the installment must have recovered {} units in all",
        recovered.value
    );
    Observed {
        recovery_note,
        retained_note,
        spent_input,
        recovered_units,
        retained_units,
        cash_draw: serde_json::to_value(cash_draw).unwrap(),
        clearing,
        funding: snapshot["result"]["funding"].clone(),
        escrow: snapshot["result"]["escrow"].clone(),
        servicing: servicing["result"].clone(),
    }
}

/// An escrow once its guarantee has been drawn: moved once, holding nothing.
pub(super) const EMPTIED_ESCROW: Balance = Balance {
    sequence: 1,
    funds: Opened::ZERO,
};

/// One accepted draw as a scenario's report carries it: the claim, the
/// transaction with the roots around it, the cash it moved, and what the
/// draw's block recorded for the facility, the clearing hold, the funding,
/// the repayment book and the two notes.
pub(super) fn draw_report(
    prepared: &PreparedClaim,
    settled: &Settled,
    observed: &Observed,
) -> Value {
    json!({
        "units":prepared.amount.value,
        "claimID":hex::encode(prepared.claim.claim_id),
        "claimCommitment":hex::encode(prepared.claim.claim_amount_commitment),
        "settlementDigest":hex::encode(prepared.draw_digest),
        "tx":settled.tx,
        "rootBefore":settled.root_before,"rootAfter":settled.root_after,
        "escrowHandle":hex::encode(settled.escrow_handle),
        "cashAccounts":{"before":settled.accounts_before,"after":settled.accounts_after},
        "unitsAfter":{"fundingAccount":settled.source_after.funds.value,"recipientAccount":settled.recipient_after.funds.value},
        "facilityDraw":observed.cash_draw,"clearing":observed.clearing,
        "funding":observed.funding,"escrow":observed.escrow,"servicing":observed.servicing,
        "nativeNoteSettlement":{"recoveryOutput":observed.recovery_note,"retainedReceivableOutput":observed.retained_note,
            "spentInputSerial":observed.spent_input,
            "unitsOpenedByGuarantorRecoveryWallet":observed.recovered_units,
            "unitsOpenedByHolderWallet":observed.retained_units},
    })
}

/// The guarantee's funding as the chain holds it, with the response it came
/// in. It is decoded with the host's own record type, so a field the query no
/// longer answers stops the run here instead of comparing as null later.
pub(super) fn funded_guarantee(
    client: &AvalancheRpcClient,
    guarantee_id: [u8; 32],
) -> (Value, FundedGuarantee) {
    let snapshot = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"guaranteeFunding","guaranteeID":hex::encode(guarantee_id)}),
    );
    let funded = serde_json::from_value(snapshot["result"]["funding"].clone())
        .expect("guaranteeFunding must answer with the funded guarantee record");
    (snapshot, funded)
}

/// The amounts a wallet opens among notes as `defmivm.note` answers them. This
/// is the receiving path a holder uses: a scan yields a note only when the
/// opening it decrypts reproduces that note's value commitment.
fn received_units(wallet: &Wallet, confirmed: &[&Value], key: &Pedersen) -> Vec<u64> {
    let point = |snapshot: &Value, field: &str| {
        let bytes: [u8; 32] =
            hex::decode(snapshot[field].as_str().expect("note field is hexadecimal"))
                .unwrap()
                .try_into()
                .unwrap();
        CompressedRistretto(bytes)
            .decompress()
            .expect("note field is a Ristretto point")
    };
    let mut ledger = NoteLedger::new(key.clone(), 64);
    for snapshot in confirmed {
        ledger.add(Note {
            one_time: point(snapshot, "oneTime"),
            value_commitment: point(snapshot, "valueCommitment"),
            ephemeral: point(snapshot, "ephemeral"),
            encrypted_opening: serde_json::from_value(snapshot["encryptedOpening"].clone())
                .expect("a confirmed note carries its recipient opening"),
        });
    }
    let mut units = ledger
        .scan(wallet, key)
        .into_iter()
        .map(|(_, opening)| opening.value)
        .collect::<Vec<_>>();
    units.sort_unstable();
    units
}

pub(super) fn account_snapshots(peers: &[AvalancheRpcClient], handle: [u8; 32]) -> Vec<Value> {
    peers
        .iter()
        .map(|peer| {
            rpc(
                peer,
                "defmivm.account",
                json!({"handle":hex::encode(handle)}),
            )
        })
        .collect()
}

/// Require that every validator, at `root`, holds the account as `expected`:
/// it opens to those funds and has moved that many times. Returns each
/// validator's answer.
pub(super) fn require_account(
    peers: &[AvalancheRpcClient],
    root: &Value,
    name: &str,
    handle: [u8; 32],
    expected: Balance,
) -> Vec<Value> {
    let snapshots = account_snapshots(peers, handle);
    assert_peers(name, &snapshots, root);
    assert_eq!(
        snapshots[0]["commitment"],
        hex::encode(expected.funds.commitment()),
        "{name} must open to {} units",
        expected.funds.value
    );
    assert_eq!(
        snapshots[0]["sequence"], expected.sequence,
        "{name} must have moved {} times",
        expected.sequence
    );
    snapshots
}

/// A note as every validator answers it.
pub(super) fn note_snapshots(peers: &[AvalancheRpcClient], note_id: [u8; 32]) -> Vec<Value> {
    peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.note", json!({"noteID":hex::encode(note_id)})))
        .collect()
}

/// Whether a note's serial has been used, as every validator answers it.
pub(super) fn nullifier_snapshots(
    peers: &[AvalancheRpcClient],
    serial_point: [u8; 32],
) -> Vec<Value> {
    peers
        .iter()
        .map(|peer| {
            rpc(
                peer,
                "defmivm.noteSerial",
                json!({"serialPoint":hex::encode(serial_point)}),
            )
        })
        .collect()
}

/// Every validator must give the same answer, read at `root`.
pub(super) fn assert_peers(label: &str, snapshots: &[Value], root: &Value) {
    assert_eq!(snapshots.len(), 5, "{label} requires all five peers");
    assert!(
        snapshots.windows(2).all(|pair| pair[0] == pair[1]),
        "{label} differs across peers"
    );
    assert!(
        snapshots
            .iter()
            .all(|snapshot| &snapshot["stateRoot"] == root),
        "{label} is not read at the expected root"
    );
}
