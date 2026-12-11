//! Preparing one guarantee claim: `prepare` signs everything the claim
//! carries against the state it reads, and the prepared claim can then be
//! offered over any root. `claim_settlement` submits it and reads it back.
//!
//! All writes go through the ordinary quorum-authorized application RPC. The
//! note openings, FROST shares, and verifier signing material stay in memory.

use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::{approval_json, frost_sign, id, now, rpc, state_root, threshold_range, wire, Opened};
use aethel_core::{
    DefaultAttestation, GuaranteeClaim, GuaranteeCommitment, ReceivableIssuance, ReceivableSeries,
    SettlementEvidence,
};
use aethel_defmi_host::{
    collateral::{claim_intent, settlement_digest, GuaranteeSettlement, SuccessorFace},
    note_assignment::NoteAssignment,
    onchain_servicing::{
        prove_amount, prove_claim_limit, AmountPurpose, Assessment, ClaimAllocation,
        ClaimLimitProof, ClaimLimitWitness, CollectionTerms,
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
    note_chain::NoteOutput,
    notes::{NoteLedger, Opening, RecoverySlot, Wallet},
    settlement_verifier::SettlementVerifierConfig,
};
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use zkfmi_zk::pedersen::Pedersen;

/// The identifier seeds of one claim: the claim, the operation that records
/// it, and its zkPI instruction.
#[derive(Clone, Copy)]
pub(super) struct ClaimSeeds {
    pub claim: u8,
    pub operation: u8,
    pub instruction: u8,
}
pub(super) const FIRST_CLAIM: ClaimSeeds = ClaimSeeds {
    claim: 0xd1,
    operation: 0xd2,
    instruction: 0xd3,
};

/// The receivable note a claim spends, as its holder's wallet has it.
#[derive(Clone, Copy)]
pub(super) struct Holding<'a> {
    /// The holder's copy of the note ledger. It holds every note of `ring`.
    pub ledger: &'a NoteLedger,
    /// The notes the spend is proved over, in order. `note` is one of them.
    pub ring: &'a [NoteOutput],
    pub note: &'a NoteOutput,
    pub wallet: &'a Wallet,
    pub opening: &'a Opening,
    /// What came with the note if it reached its holder by transfer. `None`
    /// offers the note as the one the issuance named.
    pub transferred: Option<&'a Transferred>,
}

/// What the holder of a transferred receivable was handed with it.
pub(super) struct Transferred {
    /// Every whole transfer from the issued note to the held one, in order,
    /// each with its transferor's proof of which note it spent.
    pub assignments: Vec<NoteAssignment>,
    /// The blinding of the issued note's face value. The claim proves the
    /// held note carries that face under a blinding of its own.
    pub issued_blinding: Scalar,
}

impl<'a> Holding<'a> {
    /// Receivable note `index` in the wallet the CSD issued it to.
    pub fn issued(notes: &'a IssuedNotes, index: usize) -> Self {
        let fixtures = &notes.receivable_note_fixtures;
        let note = &fixtures.notes[index];
        Self {
            ledger: &fixtures.ledger,
            ring: &notes.receivable_ring,
            note: &note.output,
            wallet: &note.wallet,
            opening: &note.opening,
            transferred: None,
        }
    }
}

/// The installment as the creditor's books hold it when the claim is
/// prepared: what is due, what has been paid, and what earlier claims have
/// already recovered. The claim's proofs are made against these amounts.
#[derive(Clone, Copy)]
pub(super) struct Installment {
    pub due: Opened,
    pub paid: Opened,
    pub recovered: Opened,
}

pub(super) struct ClaimInputs<'a> {
    pub net: &'a Network,
    pub issuance: &'a ReceivableIssuance,
    pub guarantee: &'a GuaranteeCommitment,
    pub coverage: Opened,
    pub default_attestation: &'a DefaultAttestation,
    pub assessment: &'a Assessment,
    pub series: &'a ReceivableSeries,
    pub verifier: &'a SettlementVerifierConfig,
    pub frost_keys: &'a BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pub frost_public: &'a frost::keys::PublicKeyPackage,
    pub holding: Holding<'a>,
    pub service_terms: &'a CollectionTerms,
    pub installment: Installment,
    /// What the claim draws from the guarantee.
    pub claim: Opened,
    pub recipient_handle: [u8; 32],
    pub recovery_wallet: &'a Wallet,
    pub recovery_slot: &'a RecoverySlot,
    pub seeds: ClaimSeeds,
}

/// A claim with everything it needs to be offered: the request, its zkPI, the
/// native note spend that hands the guarantor its recovery, the proofs that
/// the amount is the lesser of the coverage and the shortfall left, and, for
/// a transferred note, the proof that it is the issued receivable.
pub(super) struct PreparedClaim {
    pub claim: GuaranteeClaim,
    pub amount: Opened,
    /// The receivable note the claim spends.
    pub receivable_note_id: [u8; 32],
    pub statement: [u8; 32],
    pub settlement: GuaranteeSettlement,
    pub spend_digest: [u8; 32],
    pub draw_digest: [u8; 32],
    pub stream_root: [u8; 32],
    instruction: Vec<u8>,
    allocations: Vec<ClaimAllocation>,
    limit_proof: ClaimLimitProof,
}

/// Build and sign a claim against the stream, the book and the assessment as
/// they stand now. Nothing is submitted. The proofs name the assessment's
/// event, so a claim prepared before a payment or another recovery is a claim
/// on a state the chain no longer holds.
pub(super) fn prepare(args: &ClaimInputs<'_>) -> PreparedClaim {
    let client = &args.net.peers[0];
    let holding = &args.holding;
    let note = holding.note;
    let face_value = holding.opening.value;
    let recipient = CompressedRistretto(args.recipient_handle)
        .decompress()
        .expect("recipient handle must be a compressed Ristretto point");
    let claim_value = args.claim.value;
    let claim_blinding = args.claim.blinding;
    let key = Pedersen::new(b"qomm:defmi:v1");
    let claim_commitment = key.commit(&Scalar::from(claim_value), &claim_blinding);
    let claim_id = id(args.seeds.claim);
    let mut claim = GuaranteeClaim {
        operation_id: id(args.seeds.operation),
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
        claimed_at: now(),
    };
    let intent = claim_intent(&claim).unwrap();
    let spend = defmi_avalanche_vm::application_note::ReceivableSpend::build_recovery(
        holding.ledger,
        note.note_id,
        holding.ring,
        note.asset_id,
        [0; 32],
        [0; 32],
        holding.opening,
        &[
            (args.recovery_wallet.address, claim_value),
            (
                holding.wallet.address,
                face_value
                    .checked_sub(claim_value)
                    .expect("a claim cannot exceed the receivable it spends"),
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
    // What the installment still owes once this claim is recovered, and what
    // the claim leaves of the coverage. The chain accepts the claim only if
    // one of the two is zero.
    let Installment {
        due,
        paid,
        recovered,
    } = args.installment;
    let remaining = due.minus(paid).minus(recovered).minus(args.claim);
    let unused_limit = args.coverage.minus(args.claim);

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
        claim_value,
        claim_blinding,
        args.verifier.amount_bits as usize,
        AMOUNT_RANGE_CONTEXT,
    );
    let price_range = threshold_range(
        &key,
        claim_value,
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
        id(args.seeds.instruction),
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
        receivable_note_id: note.note_id,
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
    let statement = claim.statement().unwrap();
    let limit_proof = prove_claim_limit(
        statement,
        args.assessment.event_digest,
        claim.claim_amount_commitment,
        args.guarantee.coverage_commitment,
        unused_limit.commitment(),
        remaining.commitment(),
        ClaimLimitWitness {
            claim: claim_value,
            claim_blinding,
            unused_limit: unused_limit.value,
            unused_limit_blinding: unused_limit.blinding,
            remaining: remaining.value as u128,
            remaining_blinding: remaining.blinding,
        },
    )
    .unwrap();
    let allocation = ClaimAllocation {
        installment: 1,
        amount: claim.claim_amount_commitment,
        amount_proof: prove_amount(
            AmountPurpose::ClaimAllocation {
                claim: statement,
                event: args.assessment.event_digest,
                installment: 1,
            },
            claim_value,
            claim_blinding,
        )
        .unwrap(),
        remainder_proof: prove_amount(
            AmountPurpose::ClaimRemainder {
                claim: statement,
                event: args.assessment.event_digest,
                installment: 1,
            },
            remaining.value,
            remaining.blinding,
        )
        .unwrap(),
    };
    // A transferred note is offered with every transfer that led to it and
    // a proof that it still carries the face value the issuance named.
    let successor_face = holding.transferred.map(|transferred| {
        SuccessorFace::prove(
            intent,
            [args.issuance.receivable_reference, note.note_id],
            [args.issuance.face_value_commitment, note.value_commitment],
            holding.opening.blinding - transferred.issued_blinding,
            transferred.assignments.clone(),
        )
        .expect("the held note and the issued note must open to the same face value")
    });
    PreparedClaim {
        claim,
        amount: args.claim,
        receivable_note_id: note.note_id,
        statement,
        settlement: GuaranteeSettlement {
            spend,
            other_covered: Vec::new(),
            successor_face,
        },
        spend_digest,
        draw_digest,
        stream_root,
        instruction,
        allocations: vec![allocation],
        limit_proof,
    }
}

impl PreparedClaim {
    /// The transaction that offers this claim, with the quorum's approval over
    /// `parent`. Every approval makes a transaction of its own, so offering a
    /// claim again over a later root is asking again, not resending.
    pub fn envelope(&self, net: &Network, parent: [u8; 32]) -> Value {
        let approvers = net
            .keys
            .iter()
            .take(3)
            .map(|(key, signer)| (key.clone(), signer.clone()))
            .collect();
        let quorum = net
            .authorizer
            .approve(self.statement, parent, &approvers)
            .unwrap();
        let mut params = json!({"request":wire(&self.claim),"zkpi":BASE64.encode(&self.instruction),"settlement":wire(&self.settlement),
            "allocations":wire(&self.allocations),"limitProof":wire(&self.limit_proof)});
        params["approval"] = approval_json(&quorum);
        params["expectedBeforeRoot"] = json!(hex::encode(parent));
        json!({"application":"aethel.v1","method":"defmivm.issueAethelGuaranteeClaim","params":params})
    }

    /// Offer the claim over the root the chain holds now and return what the
    /// validator answered, without waiting for the outcome.
    pub fn offer(&self, net: &Network) -> Value {
        let client = &net.peers[0];
        rpc(
            client,
            "defmivm.issueApplication",
            self.envelope(net, state_root(client)),
        )
    }
}
