//! Live guarantee draw and servicing acceptance on the five-validator chain.
//!
//! All writes go through the ordinary quorum-authorized application RPC. The
//! note openings, FROST shares, and verifier signing material stay in memory.

use super::{id, now, rpc, wait_accepted, wait_refused, wire};
use aethel_core::{
    DefaultAttestation, GuaranteeClaim, GuaranteeCommitment, ReceivableIssuance, ReceivableSeries,
    SettlementEvidence,
};
use aethel_defmi_host::{
    collateral::{claim_intent, settlement_digest, FundedGuarantee, GuaranteeSettlement},
    onchain_servicing::{
        prove_amount, prove_claim_limit, AmountPurpose, Assessment, ClaimAllocation,
        ClaimLimitWitness, CollectionTerms,
    },
};
use aethel_zkpi::{
    frost,
    receivable::{
        digest_for as receivable_digest, ProviderReference, ReceivableExecutionContext,
        ReceivableInstruction, ReceivableOperation,
    },
    receivable_wire, Bounds, PartialInstruction, AMOUNT_RANGE_CONTEXT, DEFAULT_DOMAIN,
    PRICE_RANGE_CONTEXT,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use curve25519_dalek::{
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use defmi::{
    avalanche::AvalancheRpcClient,
    facility::{AccountOpening, QuorumAuthorizer},
    governance::GovernanceSigner,
    notes::{note_nullifier, Note, NoteLedger, RecoverySlot, Wallet},
    settlement_verifier::SettlementVerifierConfig,
};
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path};
use zkfmi_zk::pedersen::Pedersen;
use zkpi_proofs::threshold_range::{
    deal_bits, joint_prove_range_from_contributions, ThresholdRangeProof,
};

use super::native_notes::{self, CsdNoteFixtureSet};

/// The ledger's answer to a claim on a default whose shortfall has since been
/// paid down. The first draw records its recovery on the installment, so the
/// same default cannot support a second one.
const RECLAIM_REFUSAL: &str = "repayment state has changed since the shortfall was proven";

pub(super) struct DrawInputs<'a> {
    pub peers: &'a [AvalancheRpcClient],
    pub authorizer: &'a QuorumAuthorizer,
    pub governance_signers: &'a BTreeMap<String, GovernanceSigner>,
    pub issuance: &'a ReceivableIssuance,
    pub guarantee: &'a GuaranteeCommitment,
    pub default_attestation: &'a DefaultAttestation,
    pub series: &'a ReceivableSeries,
    pub verifier: &'a SettlementVerifierConfig,
    pub frost_keys: &'a BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pub frost_public: &'a frost::keys::PublicKeyPackage,
    pub receivable_notes: &'a CsdNoteFixtureSet,
    pub receivable_note_index: usize,
    pub service_terms: &'a CollectionTerms,
    pub assessment: &'a Assessment,
    pub source_handle: [u8; 32],
    pub recipient_handle: [u8; 32],
    pub source_account: &'a AccountOpening,
    pub recipient_account: &'a AccountOpening,
    pub face_value: u64,
    pub claim_value: u64,
    pub claim_blinding: Scalar,
    pub due_blinding: Scalar,
    pub paid_blinding: Scalar,
    pub coverage_blinding: Scalar,
    pub recovery_wallet: &'a Wallet,
    pub recovery_slot: &'a RecoverySlot,
    pub evidence_dir: &'a Path,
}

pub(super) fn run(args: DrawInputs<'_>) -> Value {
    assert_eq!(
        args.peers.len(),
        5,
        "draw acceptance requires five validators"
    );
    assert_eq!(
        args.claim_value, 40,
        "L1 case must draw the proven 40-unit shortfall"
    );
    assert_eq!(args.face_value, 100);
    let client = &args.peers[0];
    let before_root = rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"].clone();
    let before_roots = args
        .peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
        .collect::<Vec<_>>();
    assert!(
        before_roots.windows(2).all(|pair| pair[0] == pair[1]),
        "validators diverged before draw"
    );

    let (note, ring) =
        native_notes::receivable_material(args.receivable_notes, args.receivable_note_index)
            .unwrap();
    let recipient = CompressedRistretto(args.recipient_handle)
        .decompress()
        .expect("recipient handle must be a compressed Ristretto point");
    let claim_blinding = args.claim_blinding;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let claim_commitment = key.commit(&Scalar::from(args.claim_value), &claim_blinding);
    let claim_id = id(0xd1);
    let mut claim = GuaranteeClaim {
        operation_id: id(0xd2),
        claim_id,
        guarantee_id: args.guarantee.guarantee_id,
        issuance_id: args.issuance.issuance_id,
        default_attestation_id: args.default_attestation.attestation_id,
        claim_amount_commitment: claim_commitment.compress().to_bytes(),
        recovery_recipient_commitment: recipient.compress().to_bytes(),
        evidence: SettlementEvidence {
            rail_id: aethel_defmi_host::defmi_rail_id(),
            instruction_digest: [0; 32],
            settlement_digest: [0; 32],
            proof_digest: Some([0; 32]),
        },
        claimed_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    let intent = claim_intent(&claim).unwrap();
    let spend = defmi_avalanche_vm::application_note::ReceivableSpend::build_recovery(
        &args.receivable_notes.ledger,
        note.output.note_id,
        &ring,
        note.output.asset_id,
        [0; 32],
        [0; 32],
        &note.opening,
        &[
            (args.recovery_wallet.address.clone(), args.claim_value),
            (
                note.wallet.address.clone(),
                args.face_value - args.claim_value,
            ),
        ],
        args.recovery_slot,
        claim_blinding,
        intent,
        &mut OsRng,
    )
    .expect("build the native CSD note spend");
    let spend_digest = spend.digest().unwrap();
    let draw_digest = settlement_digest(intent, &spend).unwrap();
    let due_value = 100u64;
    let paid_value = 60u64;
    let remaining_value = due_value - paid_value - args.claim_value;
    let remaining_blinding = args.due_blinding - args.paid_blinding - claim_blinding;
    let unused_limit_value = args.face_value - args.claim_value;
    let unused_limit_blinding = args.coverage_blinding - claim_blinding;

    // Read the canonical post-default stream and book state before signing the
    // claim-specific zkPI so its root and stream version are fenced in context.
    let stream_head = rpc(
        client,
        "defmivm.queryApplication",
        json!({
            "application":"aethel.v1", "method":"streamHead", "streamID":hex::encode(args.service_terms.stream_id)
        }),
    );
    let stream: aethel_core::StreamState =
        serde_json::from_value(stream_head["result"]["stream"].clone()).unwrap();
    let stream_root = stream.root().unwrap();
    assert_eq!(
        stream_head["result"]["streamRoot"],
        hex::encode(stream_root)
    );
    assert_eq!(stream.status, aethel_provider_sdk::StreamStatus::Defaulted);

    let amount_range = threshold_range(
        &key,
        args.claim_value,
        claim_blinding,
        args.verifier.amount_bits as usize,
        AMOUNT_RANGE_CONTEXT,
    );
    let price_range = threshold_range(
        &key,
        args.claim_value,
        claim_blinding,
        args.verifier.price_bits as usize,
        PRICE_RANGE_CONTEXT,
    );
    let claim_partial = PartialInstruction::from_threshold_ranges(
        &key,
        &Bounds {
            amount_bits: args.verifier.amount_bits as usize,
            price_bits: args.verifier.price_bits as usize,
            max_horizon: args.verifier.max_horizon,
        },
        claim_commitment,
        claim_commitment,
        key.commit(&Scalar::from(3u64), &Scalar::from(115u64)),
        amount_range,
        price_range,
        RistrettoPoint::mul_base(&Scalar::from(115u64)),
        recipient,
        now() + 500,
        id(0xd3),
        spend_digest,
    )
    .unwrap();
    let partial_digest = claim_partial.digest_for(DEFAULT_DOMAIN);
    let pq_claim =
        zkfmi_crypto::test_support::approve(&args.verifier.pq_committee, &partial_digest, 100);
    let claim_base = claim_partial.sealed_hybrid(
        frost_sign(args.frost_keys, args.frost_public, &partial_digest),
        pq_claim,
    );
    let context = ReceivableExecutionContext {
        operation: ReceivableOperation::ClaimGuarantee,
        venue_id: args.verifier.venue_id,
        defmi_id: args.verifier.defmi_id,
        verifier_epoch: args.verifier.epoch,
        aethel_domain_id: args.series.aethel_domain_id,
        request_id: args.issuance.request_id,
        action_id: claim_id,
        series_id: args.series.series_id,
        stream_id: args.service_terms.stream_id,
        stream_state_version: stream.version,
        before_stream_state_root: stream_root,
        after_stream_state_root: stream_root,
        eligible_commitment: stream.eligible_commitment,
        before_pledged_commitment: stream.pledged_commitment,
        after_pledged_commitment: stream.pledged_commitment,
        receivable_note_id: note.output.note_id,
        settlement_asset_id: stream.settlement_asset_id,
        credit: ProviderReference::absent(),
        guarantee: ProviderReference {
            artifact_id: args.guarantee.guarantee_id,
            provider_id: args.guarantee.provider_id,
            backing_id: args.guarantee.backing.hold_id,
        },
        funding: ProviderReference::absent(),
        policy_digest: args.series.policy.claim_policy_digest,
        relation_proof_digest: spend_digest,
        operation_nullifier: claim_id,
        before_aethel_root: hex::decode(stream_head["result"]["bookRoot"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    };
    let authorization_digest = receivable_digest(&claim_base, &context, DEFAULT_DOMAIN).unwrap();
    let instruction = receivable_wire::encode(&ReceivableInstruction {
        pq_authorization: Some(zkfmi_crypto::test_support::approve(
            &args.verifier.pq_committee,
            &authorization_digest,
            100,
        )),
        instruction: claim_base,
        context,
        eligibility_remaining: None,
        authorization: frost_sign(args.frost_keys, args.frost_public, &authorization_digest),
    });
    claim.evidence.instruction_digest = Sha256::digest(&instruction).into();
    claim.evidence.settlement_digest = draw_digest;
    claim.evidence.proof_digest = Some(spend_digest);
    let claim_statement = claim.statement().unwrap();
    let unused_limit = key
        .commit(&Scalar::from(unused_limit_value), &unused_limit_blinding)
        .compress()
        .to_bytes();
    let remaining = key
        .commit(&Scalar::from(remaining_value), &remaining_blinding)
        .compress()
        .to_bytes();
    let limit_proof = prove_claim_limit(
        claim_statement,
        args.assessment.event_digest,
        claim.claim_amount_commitment,
        args.guarantee.coverage_commitment,
        unused_limit,
        remaining,
        ClaimLimitWitness {
            claim: args.claim_value,
            claim_blinding,
            unused_limit: unused_limit_value,
            unused_limit_blinding,
            remaining: remaining_value as u128,
            remaining_blinding,
        },
    )
    .unwrap();
    let allocation = ClaimAllocation {
        installment: 1,
        amount: claim.claim_amount_commitment,
        amount_proof: prove_amount(
            AmountPurpose::ClaimAllocation {
                claim: claim_statement,
                event: args.assessment.event_digest,
                installment: 1,
            },
            args.claim_value,
            claim_blinding,
        )
        .unwrap(),
        remainder_proof: prove_amount(
            AmountPurpose::ClaimRemainder {
                claim: claim_statement,
                event: args.assessment.event_digest,
                installment: 1,
            },
            remaining_value,
            remaining_blinding,
        )
        .unwrap(),
    };
    let settlement = GuaranteeSettlement {
        spend,
        other_covered: Vec::new(),
        successor_face: None,
    };
    let allocations = vec![allocation];
    let before_bytes: [u8; 32] = hex::decode(before_root.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let (funding_before, funded_before) = funded_guarantee(client, args.guarantee.guarantee_id);
    assert_eq!(funding_before["stateRoot"], before_root);
    assert!(
        funded_before.draw.is_none(),
        "guarantee must be funded before draw"
    );
    assert_eq!(
        funded_before.recovery_note, None,
        "no recovery note may exist before the draw"
    );
    let escrow_handle = funded_before.escrow();
    let source_before = account_snapshots(&args.peers, args.source_handle);
    let recipient_before = account_snapshots(&args.peers, args.recipient_handle);
    let escrow_before = account_snapshots(&args.peers, escrow_handle);
    assert_account_peers(
        "source before claim",
        &source_before,
        before_root.as_str().unwrap(),
    );
    assert_account_peers(
        "recipient before claim",
        &recipient_before,
        before_root.as_str().unwrap(),
    );
    assert_account_peers(
        "escrow before claim",
        &escrow_before,
        before_root.as_str().unwrap(),
    );
    let expected_source_before = point_sub(
        args.source_account.commitment,
        args.guarantee.coverage_commitment,
    );
    assert_eq!(
        source_before[0]["commitment"],
        hex::encode(expected_source_before)
    );
    assert_eq!(source_before[0]["sequence"], 1);
    assert_eq!(
        recipient_before[0]["commitment"],
        hex::encode(args.recipient_account.commitment)
    );
    assert_eq!(recipient_before[0]["sequence"], 0);
    assert_eq!(
        escrow_before[0]["commitment"],
        hex::encode(args.guarantee.coverage_commitment)
    );
    assert_eq!(escrow_before[0]["sequence"], 0);
    let approvers = args
        .governance_signers
        .iter()
        .take(3)
        .map(|(key, signer)| (key.clone(), signer.clone()))
        .collect();
    let claim_envelope = |parent: [u8; 32]| {
        let quorum = args
            .authorizer
            .approve(claim_statement, parent, &approvers)
            .unwrap();
        let mut params = json!({"request":wire(&claim),"zkpi":BASE64.encode(&instruction),"settlement":wire(&settlement),
            "allocations":wire(&allocations),"limitProof":wire(&limit_proof)});
        params["approval"] = super::approval_json(&quorum);
        params["expectedBeforeRoot"] = json!(hex::encode(parent));
        json!({"application":"aethel.v1","method":"defmivm.issueAethelGuaranteeClaim","params":params})
    };
    let envelope = claim_envelope(before_bytes);
    let issued = wait_accepted(
        client,
        &rpc(client, "defmivm.issueApplication", envelope.clone()),
        "defmivm.issueAethelGuaranteeClaim",
    );
    let root_after_claim = rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"].clone();
    assert_eq!(root_after_claim, issued["afterRoot"]);
    let source_after_claim = account_snapshots(&args.peers, args.source_handle);
    let recipient_after_claim = account_snapshots(&args.peers, args.recipient_handle);
    let escrow_after_claim = account_snapshots(&args.peers, escrow_handle);
    assert_account_peers(
        "source after claim",
        &source_after_claim,
        root_after_claim.as_str().unwrap(),
    );
    assert_account_peers(
        "recipient after claim",
        &recipient_after_claim,
        root_after_claim.as_str().unwrap(),
    );
    assert_account_peers(
        "escrow after claim",
        &escrow_after_claim,
        root_after_claim.as_str().unwrap(),
    );
    let expected_source_after = point_sub(
        args.source_account.commitment,
        claim.claim_amount_commitment,
    );
    let expected_recipient_after = point_add(
        args.recipient_account.commitment,
        claim.claim_amount_commitment,
    );
    assert_eq!(
        source_after_claim[0]["commitment"],
        hex::encode(expected_source_after)
    );
    assert_eq!(source_after_claim[0]["sequence"], 2);
    assert_eq!(
        recipient_after_claim[0]["commitment"],
        hex::encode(expected_recipient_after)
    );
    assert_eq!(recipient_after_claim[0]["sequence"], 1);
    assert_eq!(escrow_after_claim[0]["commitment"], hex::encode([0; 32]));
    assert_eq!(escrow_after_claim[0]["sequence"], 1);
    // Resending the exact signed envelope resolves to the same accepted tx;
    // consensus has no second state transition to apply.
    let replay = rpc(client, "defmivm.issueApplication", envelope);
    let replay_status = wait_accepted(client, &replay, "defmivm.issueAethelGuaranteeClaim replay");
    assert_eq!(
        issued["txID"], replay["txID"],
        "exact envelope replay must resolve to the same transaction"
    );

    // Asking again is a different act from resending. The creditor obtains a
    // fresh quorum approval over the settled root, which makes a new
    // transaction that every validator has to execute; each refuses it,
    // because the recovery the first draw recorded has changed the
    // installment its default named.
    let settled_bytes: [u8; 32] = hex::decode(root_after_claim.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let second = rpc(
        client,
        "defmivm.issueApplication",
        claim_envelope(settled_bytes),
    );
    assert_ne!(
        second["txID"], issued["txID"],
        "a claim approved again must be a transaction of its own"
    );
    let refusals = wait_refused(
        args.peers,
        &second,
        "second defmivm.issueAethelGuaranteeClaim",
    );
    assert_eq!(
        refusals.len(),
        5,
        "every validator must answer the second claim"
    );
    for refusal in &refusals {
        assert_eq!(
            refusal["reason"], RECLAIM_REFUSAL,
            "the second claim must be refused for the recovered shortfall: {refusal}"
        );
    }

    let root_after = rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"].clone();
    assert_eq!(
        root_after_claim, root_after,
        "neither a resend nor a second claim may move cash or change the ledger"
    );
    let source_after_replay = account_snapshots(&args.peers, args.source_handle);
    let recipient_after_replay = account_snapshots(&args.peers, args.recipient_handle);
    let escrow_after_replay = account_snapshots(&args.peers, escrow_handle);
    assert_eq!(
        source_after_replay, source_after_claim,
        "source account changed on replay"
    );
    assert_eq!(
        recipient_after_replay, recipient_after_claim,
        "recipient account changed on replay"
    );
    assert_eq!(
        escrow_after_replay, escrow_after_claim,
        "escrow changed on replay"
    );
    let peer_roots_after = args
        .peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.stateRoot", json!({}))["stateRoot"].clone())
        .collect::<Vec<_>>();
    assert!(
        peer_roots_after.windows(2).all(|pair| pair[0] == pair[1]),
        "validators diverged after draw"
    );
    let (snapshot, funded) = funded_guarantee(client, args.guarantee.guarantee_id);
    let servicing = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"servicing","streamID":hex::encode(args.service_terms.stream_id)}),
    );
    for (name, snapshot) in [("funding", &snapshot), ("servicing", &servicing)] {
        assert_eq!(
            snapshot["stateRoot"], root_after,
            "{name} snapshot must share the claim root"
        );
        assert_eq!(
            snapshot["blockID"], issued["blockID"],
            "{name} snapshot must share the claim block"
        );
        assert_eq!(
            snapshot["acceptedHeight"], issued["height"],
            "{name} snapshot must share the claim height"
        );
    }
    let clearing = snapshot["result"]["clearing"].clone();
    let funding = snapshot["result"]["funding"].clone();
    let escrow = snapshot["result"]["escrow"].clone();
    let expected_claim = serde_json::to_value(claim.claim_amount_commitment).unwrap();
    assert_eq!(
        snapshot["result"]["claim"]["paid"], expected_claim,
        "guarantee funding query must record the exact 40-unit claim commitment"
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
        "the draw must be paid to the creditor account the claim names"
    );
    assert_eq!(
        cash_draw.returned,
        point_sub(
            args.guarantee.coverage_commitment,
            claim.claim_amount_commitment
        ),
        "the coverage the claim did not draw must be what returned to the funding account"
    );
    assert_eq!(
        cash_draw.statement, draw_digest,
        "the draw must carry the settlement digest the claim was approved for"
    );
    assert_eq!(
        funded.recovery_slot.one_time, args.recovery_slot.one_time,
        "the funded recovery destination must remain the one authorized before default"
    );
    assert_eq!(
        funded.recovery_note,
        Some(settlement.spend.outputs[0].note_id),
        "the funded recovery slot must receive the first native output"
    );
    assert_eq!(
        settlement.spend.outputs.len(),
        2,
        "claim must create recovery and receivable outputs"
    );
    let recovery_output = &settlement.spend.outputs[0];
    let receivable_output = &settlement.spend.outputs[1];
    assert_eq!(
        recovery_output.value_commitment,
        claim.claim_amount_commitment
    );
    let recovery_note_peers = note_snapshots(&args.peers, recovery_output.note_id);
    let receivable_note_peers = note_snapshots(&args.peers, receivable_output.note_id);
    assert_note_peers(
        "recovery note",
        &recovery_note_peers,
        root_after.as_str().unwrap(),
    );
    assert_note_peers(
        "retained receivable note",
        &receivable_note_peers,
        root_after.as_str().unwrap(),
    );
    assert_eq!(
        recovery_note_peers[0]["valueCommitment"],
        hex::encode(recovery_output.value_commitment)
    );
    assert_eq!(
        receivable_note_peers[0]["valueCommitment"],
        hex::encode(receivable_output.value_commitment)
    );
    // The retained note's blinding is fresh, so its commitment cannot be
    // recomputed from the input. What each side holds is what its own wallet
    // opens from the notes the chain confirmed.
    let confirmed_notes = [&recovery_note_peers[0], &receivable_note_peers[0]];
    let recovered_units = received_units(args.recovery_wallet, &confirmed_notes, &key);
    let retained_units = received_units(&note.wallet, &confirmed_notes, &key);
    assert_eq!(
        recovered_units,
        vec![args.claim_value],
        "the guarantor's recovery wallet must open exactly the drawn amount"
    );
    assert_eq!(
        retained_units,
        vec![args.face_value - args.claim_value],
        "the creditor's wallet must open exactly the receivable the draw left"
    );
    let nullifier = note_nullifier(&note.opening.serial).compress().to_bytes();
    let nullifier_peers = nullifier_snapshots(&args.peers, nullifier);
    assert_note_peers(
        "spent receivable nullifier",
        &nullifier_peers,
        root_after.as_str().unwrap(),
    );
    assert!(
        nullifier_peers[0]["spent"].as_bool().unwrap(),
        "input receivable nullifier must be spent"
    );
    assert_eq!(
        clearing["status"], "consumed",
        "clearing hold must be consumed in the claim transaction"
    );
    let servicing_recovered = &servicing["result"]["book"]["cursors"][0]["recovered"];
    assert_eq!(
        servicing_recovered, &expected_claim,
        "servicing allocation must record the same claim commitment"
    );
    let report = json!({
        "status":"passed",
        "beforeRoot":before_root,"afterRoot":root_after,"peerRootsBefore":before_roots,"peerRootsAfter":peer_roots_after,
        "identifiers":{"sourceHandle":hex::encode(args.source_handle),"recipientHandle":hex::encode(args.recipient_handle),
            "receivableNoteID":hex::encode(note.output.note_id),"recoverySlotOneTime":hex::encode(args.recovery_slot.one_time)},
        "claim":{"tx":issued,"replay":replay_status,
            "secondClaim":{"txID":second["txID"],"refusedBy":refusals},
            "claimID":hex::encode(claim_id),"units":args.claim_value,
            "claimCommitment":hex::encode(claim.claim_amount_commitment),"spendDigest":hex::encode(spend_digest),
            "settlementDigest":hex::encode(draw_digest)},
        "cashAccounts":{
            "escrowHandle":hex::encode(escrow_handle),
            "beforeClaim":{"source":source_before,"recipient":recipient_before,"escrow":escrow_before},
            "afterClaim":{"source":source_after_claim,"recipient":recipient_after_claim,"escrow":escrow_after_claim},
            "afterReplay":{"source":source_after_replay,"recipient":recipient_after_replay,"escrow":escrow_after_replay}},
        "nativeNoteSettlement":{"recoveryOutput":recovery_note_peers,"retainedReceivableOutput":receivable_note_peers,
            "spentInputSerial":nullifier_peers,
            "unitsOpenedByGuarantorRecoveryWallet":recovered_units,"unitsOpenedByCreditorWallet":retained_units},
        "atomicState":{"txID":issued["txID"],"blockID":issued["blockID"],"height":issued["height"],
            "stateRoot":root_after,"facilityDraw":cash_draw,"clearing":clearing,
            "servicing":servicing["result"]},
        "snapshot":{"funding":funding,"escrow":escrow,"clearing":clearing,
            "servicing":servicing["result"],"streamRoot":hex::encode(stream_root)},
        "note":"FROST shares, note openings, and recipient key material remain memory-only"
    });
    fs::write(
        args.evidence_dir.join("l1-draw.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    report
}

/// The guarantee's funding as the chain holds it, with the response it came
/// in. It is decoded with the host's own record type, so a field the query no
/// longer answers stops the run here instead of comparing as null later.
fn funded_guarantee(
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

fn account_snapshots(peers: &[AvalancheRpcClient], handle: [u8; 32]) -> Vec<Value> {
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

fn note_snapshots(peers: &[AvalancheRpcClient], note_id: [u8; 32]) -> Vec<Value> {
    peers
        .iter()
        .map(|peer| rpc(peer, "defmivm.note", json!({"noteID":hex::encode(note_id)})))
        .collect()
}

fn nullifier_snapshots(peers: &[AvalancheRpcClient], serial_point: [u8; 32]) -> Vec<Value> {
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

fn assert_account_peers(label: &str, snapshots: &[Value], expected_root: &str) {
    assert_eq!(snapshots.len(), 5, "{label} requires all five peers");
    assert!(
        snapshots.windows(2).all(|pair| pair[0] == pair[1]),
        "{label} differs across peers"
    );
    assert!(
        snapshots
            .iter()
            .all(|snapshot| snapshot["stateRoot"] == expected_root),
        "{label} is not read at the expected root"
    );
}

fn assert_note_peers(label: &str, snapshots: &[Value], expected_root: &str) {
    assert_eq!(snapshots.len(), 5, "{label} requires all five peers");
    assert!(
        snapshots.windows(2).all(|pair| pair[0] == pair[1]),
        "{label} differs across peers"
    );
    assert!(
        snapshots
            .iter()
            .all(|snapshot| snapshot["stateRoot"] == expected_root),
        "{label} is not read at the expected root"
    );
}

fn point_add(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    (CompressedRistretto(left)
        .decompress()
        .expect("valid account commitment")
        + CompressedRistretto(right)
            .decompress()
            .expect("valid claim commitment"))
    .compress()
    .to_bytes()
}

fn point_sub(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    (CompressedRistretto(left)
        .decompress()
        .expect("valid account commitment")
        - CompressedRistretto(right)
            .decompress()
            .expect("valid coverage commitment"))
    .compress()
    .to_bytes()
}

fn frost_sign(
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
    let shares = selected
        .iter()
        .map(|identifier| {
            (
                *identifier,
                frost::round2::sign(&package, &nonces[identifier], &keys[identifier]).unwrap(),
            )
        })
        .collect();
    frost::aggregate(&package, &shares, public).unwrap()
}

fn threshold_range(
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
