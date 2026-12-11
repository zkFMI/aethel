//! The books a scenario leaves behind, as every validator answers them at the
//! block of its last draw.

use super::claim::PreparedClaim;
use super::claim_settlement::{account_snapshots, assert_peers};
use super::network::Network;
use super::{rpc, settled_root, Balance, Opened};
use serde_json::{json, Value};

/// One guarantee the scenario drew on: the hold that reserved its coverage on
/// the facility, and the claim it paid.
pub(super) struct Drawn<'a> {
    pub guarantee_id: [u8; 32],
    pub hold_id: [u8; 32],
    pub coverage: Opened,
    pub claim: &'a PreparedClaim,
}

pub(super) struct Books<'a> {
    pub stream_id: [u8; 32],
    pub facility_id: [u8; 32],
    /// The last draw's transaction as the chain accepted it.
    pub last_draw: &'a Value,
    /// Each cash account by name, with the balance it must open to.
    pub balances: &'a [(&'a str, [u8; 32], Balance)],
    /// What the installment has been paid, and has recovered, in all.
    pub paid: Opened,
    pub recovered: Opened,
    /// Every hold placed on the facility, with the claim that drew on it.
    pub drawn: &'a [Drawn<'a>],
}

/// Require every validator to answer the same books at the block of the last
/// draw: each cash account opens to its balance, the installment has been
/// paid and has recovered what `books` says, each guarantee and its hold
/// record the claim that drew on them, and the facility's limit is split
/// between what was drawn and what came back.
pub(super) fn read(net: &Network, books: &Books<'_>) -> Value {
    let peers = &net.peers;
    let last_draw = books.last_draw;
    let root = settled_root(peers, "at the end of the scenario");
    assert_eq!(
        root, last_draw["afterRoot"],
        "nothing may have changed the ledger since the last draw"
    );
    let every_peer = |method: &str, params: Value| {
        let answers = peers
            .iter()
            .map(|peer| rpc(peer, method, params.clone()))
            .collect::<Vec<_>>();
        assert_peers(method, &answers, &root);
        answers
    };
    let application = |method: &str, key: &str, value: [u8; 32]| {
        let answers = every_peer(
            "defmivm.queryApplication",
            json!({"application":"aethel.v1","method":method,key:hex::encode(value)}),
        );
        assert_eq!(
            answers[0]["blockID"], last_draw["blockID"],
            "{method} must be answered at the block of the last draw"
        );
        assert_eq!(answers[0]["acceptedHeight"], last_draw["height"]);
        answers
    };

    let mut accounts = serde_json::Map::new();
    for (name, handle, expected) in books.balances {
        let snapshots = account_snapshots(peers, *handle);
        assert_peers(name, &snapshots, &root);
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
        accounts.insert(name.to_string(), json!(snapshots));
    }

    let servicing = application("servicing", "streamID", books.stream_id);
    let cursor = &servicing[0]["result"]["book"]["cursors"][0];
    for (field, expected) in [("paid", books.paid), ("recovered", books.recovered)] {
        assert_eq!(
            cursor[field],
            serde_json::to_value(expected.commitment()).unwrap(),
            "the installment's {field} total must open to {} units",
            expected.value
        );
    }

    // Each guarantee and its hold name the claim that drew on them. Over the
    // facility, what the claims drew is outstanding, what they left of each
    // coverage is available again, and nothing is held any more.
    let (mut limit, mut outstanding, mut available) = (Opened::ZERO, Opened::ZERO, Opened::ZERO);
    let mut fundings = Vec::with_capacity(books.drawn.len());
    let mut holds = Vec::with_capacity(books.drawn.len());
    for drawn in books.drawn {
        let claim = drawn.claim;
        let funding = application("guaranteeFunding", "guaranteeID", drawn.guarantee_id);
        let result = &funding[0]["result"];
        assert_eq!(result["clearing"]["status"], "consumed");
        assert_eq!(
            result["claim"]["paid"],
            serde_json::to_value(claim.claim.claim_amount_commitment).unwrap(),
            "the guarantee must record the {} units its claim drew",
            claim.amount.value
        );
        let hold = every_peer(
            "defmivm.creditHold",
            json!({"holdID":hex::encode(drawn.hold_id)}),
        );
        assert_eq!(hold[0]["status"], "consumed");
        assert_eq!(
            hold[0]["amountCommitment"],
            hex::encode(drawn.coverage.commitment()),
            "the hold must have reserved the {} units of coverage",
            drawn.coverage.value
        );
        assert_eq!(
            hold[0]["settlementDigest"],
            hex::encode(claim.draw_digest),
            "the hold must name the settlement that consumed it"
        );
        limit = limit.plus(drawn.coverage);
        outstanding = outstanding.plus(claim.amount);
        available = available.plus(drawn.coverage.minus(claim.amount));
        fundings.push(json!(funding));
        holds.push(json!(hold));
    }
    let facility = every_peer(
        "defmivm.creditFacility",
        json!({"facilityID":hex::encode(books.facility_id)}),
    );
    for (field, expected) in [
        ("capCommitment", limit),
        ("outstandingCommitment", outstanding),
        ("availableCommitment", available),
        ("heldCommitment", Opened::ZERO),
    ] {
        assert_eq!(
            facility[0][field],
            hex::encode(expected.commitment()),
            "the facility's {field} must open to {} units",
            expected.value
        );
    }
    assert_eq!(
        facility[0]["sequence"],
        2 * books.drawn.len() as u64,
        "the facility must have moved once for each hold and once for each draw"
    );

    json!({
        "txID":last_draw["txID"],"blockID":last_draw["blockID"],"height":last_draw["height"],
        "stateRoot":root,
        "facilityUnits":{"limit":limit.value,"outstanding":outstanding.value,
            "available":available.value,"held":Opened::ZERO.value},
        "accounts":accounts,"servicing":servicing,"guaranteeFundings":fundings,
        "creditHolds":holds,"creditFacility":facility,
    })
}
