//! The single guarantee draw of the baseline scenario: the claim settles, the
//! same signed envelope sent again resolves to the same transaction, and the
//! claim approved a second time is refused by every validator.

use super::claim::{self, ClaimInputs};
use super::claim_settlement::{self, ClaimCash, STALE_SHORTFALL_REFUSAL};
use super::{require_refusal, rpc, settled_root, wait_accepted};
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) fn run(args: ClaimInputs<'_>, cash: ClaimCash, evidence_dir: &Path) -> Value {
    let net = args.net;
    let peers = &net.peers;
    let client = &peers[0];
    assert_eq!(
        args.claim.value, 40,
        "L1 case must draw the proven 40-unit shortfall"
    );
    let before_roots = peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
        .collect::<Vec<_>>();
    assert!(
        before_roots.windows(2).all(|pair| pair[0] == pair[1]),
        "validators diverged before draw"
    );

    let prepared = claim::prepare(&args);
    let settled = claim_settlement::settle(net, args.guarantee, args.coverage, &prepared, &cash);
    // Resending the exact signed envelope resolves to the same accepted tx;
    // consensus has no second state transition to apply.
    let replay = rpc(client, "defmivm.issueApplication", settled.envelope.clone());
    let replay_status = wait_accepted(client, &replay, "defmivm.issueAethelGuaranteeClaim replay");
    assert_eq!(
        settled.tx["txID"], replay["txID"],
        "exact envelope replay must resolve to the same transaction"
    );

    // Asking again is a different act from resending. The creditor obtains a
    // fresh quorum approval over the settled root, which makes a new
    // transaction that every validator has to execute; each refuses it,
    // because the recovery the first draw recorded has changed the
    // installment its default named, so the same default cannot support a
    // second draw.
    let second = require_refusal(
        peers,
        || prepared.offer(net),
        STALE_SHORTFALL_REFUSAL,
        "second defmivm.issueAethelGuaranteeClaim",
    );
    assert_ne!(
        second["txID"], settled.tx["txID"],
        "a claim approved again must be a transaction of its own"
    );

    let root_after = settled_root(peers, "after the resend and the second claim");
    assert_eq!(
        settled.root_after, root_after,
        "neither a resend nor a second claim may move cash or change the ledger"
    );
    let accounts_after_replay = claim_settlement::accounts_now(net, &cash, &settled);
    assert_eq!(
        accounts_after_replay, settled.accounts_after,
        "an account changed on replay"
    );
    let peer_roots_after = peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
        .collect::<Vec<_>>();
    assert!(
        peer_roots_after.windows(2).all(|pair| pair[0] == pair[1]),
        "validators diverged after draw"
    );
    let observed = claim_settlement::observe(
        &args,
        &prepared,
        &settled,
        args.installment.recovered.plus(args.claim),
    );
    let report = json!({
        "status":"passed",
        "beforeRoot":settled.root_before,"afterRoot":root_after,"peerRootsBefore":before_roots,"peerRootsAfter":peer_roots_after,
        "identifiers":{"sourceHandle":hex::encode(cash.source_handle),"recipientHandle":hex::encode(cash.recipient_handle),
            "receivableNoteID":hex::encode(prepared.receivable_note_id),"recoverySlotOneTime":hex::encode(args.recovery_slot.one_time)},
        "claim":{"tx":settled.tx,"replay":replay_status,
            "secondClaim":second,
            "claimID":hex::encode(prepared.claim.claim_id),"units":args.claim.value,
            "claimCommitment":hex::encode(prepared.claim.claim_amount_commitment),"spendDigest":hex::encode(prepared.spend_digest),
            "settlementDigest":hex::encode(prepared.draw_digest)},
        "cashAccounts":{
            "escrowHandle":hex::encode(settled.escrow_handle),
            "beforeClaim":settled.accounts_before,
            "afterClaim":settled.accounts_after,
            "afterReplay":accounts_after_replay},
        "nativeNoteSettlement":{"recoveryOutput":observed.recovery_note,"retainedReceivableOutput":observed.retained_note,
            "spentInputSerial":observed.spent_input,
            "unitsOpenedByGuarantorRecoveryWallet":observed.recovered_units,"unitsOpenedByCreditorWallet":observed.retained_units},
        "atomicState":{"txID":settled.tx["txID"],"blockID":settled.tx["blockID"],"height":settled.tx["height"],
            "stateRoot":root_after,"facilityDraw":observed.cash_draw,"clearing":observed.clearing,
            "servicing":observed.servicing},
        "snapshot":{"funding":observed.funding,"escrow":observed.escrow,"clearing":observed.clearing,
            "servicing":observed.servicing,"streamRoot":hex::encode(prepared.stream_root)},
        "note":"FROST shares, note openings, and recipient key material remain memory-only"
    });
    fs::write(
        evidence_dir.join("l1-draw.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    report
}
