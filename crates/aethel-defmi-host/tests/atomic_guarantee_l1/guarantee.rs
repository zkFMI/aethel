use super::clearing;
use super::facility::{Facility, Hold};
use super::network::Network;
use super::note_issuance::IssuedNotes;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{frost_key_packages, id, now, rpc, submit, verifier_wire, wire, Opened};
use aethel_core::{GuaranteeCommitment, GuaranteeStatus, LossLayer};
use aethel_defmi_host::onchain_servicing::{prove_amount, AmountPurpose};
use aethel_provider_sdk::{sign_artifact, test_support as provider_fixture, StreamState};
use aethel_zkpi::frost;
use defmi::settlement_verifier::SettlementVerifierConfig;
use rand_core::OsRng;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// What every guarantee on the stream shares: the DeCCP book that clears the
/// facility, the proof of the amount due, and the settlement verifier whose
/// quorum signs each zkPI.
pub struct Cleared {
    pub clearing_setup: clearing::ClearingSetup,
    pub due_proof: Vec<u8>,
    pub verifier: SettlementVerifierConfig,
    pub verifier_receipt: Value,
    pub frost_keys: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pub frost_public: frost::keys::PublicKeyPackage,
}

pub fn clear_facility(
    net: &Network,
    registered: &Registered,
    notes: &IssuedNotes,
    streamed: &StreamRegistered,
    facility: &Facility,
) -> Cleared {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        participant_id,
        ref quote_signer,
        provider_id,
        cash_asset_id,
        ..
    } = *registered;
    let IssuedNotes {
        ref cash_note_fixtures,
        ref capital_locked_output,
        ref member_locked_output,
        ..
    } = *notes;
    let StreamRegistered {
        ref service_terms,
        due,
        ..
    } = *streamed;
    let Facility {
        ref series,
        facility_id,
        capacity_commitment,
        ref grant,
        ..
    } = *facility;

    let mut native_submit = |method: &str, params: Value, statement: [u8; 32]| {
        net.submit_native(method, params, statement)
    };
    let mut note_rng = OsRng;
    let clearing_kyb = dekyx_core::Qualification {
        namespace: "jp.kyb".into(),
        predicate_digest: id(0x73),
    };
    let clearing_setup = clearing::setup(
        &mut native_submit,
        now(),
        4_102_444_800,
        provider_id,
        participant_id,
        &quote_signer,
        provider_id,
        provider_id,
        participant_id,
        id(0x74),
        id(0x75),
        clearing_kyb,
        &capital_locked_output,
        cash_note_fixtures.notes[0].opening.value as u128,
        &member_locked_output,
        cash_note_fixtures.notes[1].opening.value as u128,
        facility_id,
        cash_asset_id,
        grant.beneficiary_commitment,
        capacity_commitment,
        grant.collateral_commitment,
        series.series.policy.claim_policy_digest,
        grant.valid_until,
        &mut note_rng,
    )
    .unwrap();
    let due_proof = prove_amount(
        AmountPurpose::Due {
            terms: service_terms.digest().unwrap(),
            installment: 1,
        },
        due.value,
        due.blinding,
    )
    .unwrap();
    let (verifier_shares, frost_public) = aethel_zkpi::deal_quorum(7, 3, &mut note_rng).unwrap();
    let frost_keys = frost_key_packages(verifier_shares);
    let verifier = SettlementVerifierConfig {
        venue_id: id(0x76),
        defmi_id: id(0x77),
        epoch: 1,
        quote_registry_digest: id(0x78),
        quote_eligibility_bits: 16,
        quote_span_bits: 16,
        amount_bits: 8,
        price_bits: 8,
        max_horizon: 10_000,
        frost_public_package: frost_public.serialize().unwrap(),
        pq_committee: zkfmi_crypto::test_support::committee(
            Sha256::digest(frost_public.serialize().unwrap()).into(),
        ),
        valid_from: now().saturating_sub(1).max(1),
        valid_until: 4_102_444_800,
    };
    let verifier_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueSettlementVerifier",
        json!({"config":verifier_wire(&verifier)}),
        verifier.statement().unwrap(),
        false,
    );
    Cleared {
        clearing_setup,
        due_proof,
        verifier,
        verifier_receipt,
        frost_keys,
        frost_public,
    }
}

/// The identifier seeds of one guarantee commitment.
#[derive(Clone, Copy)]
pub struct GuaranteeSeeds {
    pub operation: u8,
    pub guarantee: u8,
    pub request: u8,
    pub terms: u8,
    pub proof: u8,
    pub nonce: u8,
}
pub const FIRST_GUARANTEE: GuaranteeSeeds = GuaranteeSeeds {
    operation: 0x79,
    guarantee: 0x7a,
    request: 0x7b,
    terms: 0x7c,
    proof: 0x7d,
    nonce: 0x7e,
};
pub const SECOND_GUARANTEE: GuaranteeSeeds = GuaranteeSeeds {
    operation: 0xa4,
    guarantee: 0xa5,
    request: 0xa6,
    terms: 0xa7,
    proof: 0xa8,
    nonce: 0xa9,
};

pub struct Guaranteed {
    pub guarantee: GuaranteeCommitment,
    pub coverage: Opened,
    pub guarantee_receipt: Value,
}

/// Record a guarantee backed by `hold`, against the stream as the chain holds
/// it now. A guarantee names one stream state, and an issuance changes that
/// state, so a later guarantee on the same stream is recorded after the
/// issuance before it.
pub fn record_guarantee(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    facility: &Facility,
    hold: &Hold,
    seeds: GuaranteeSeeds,
) -> Guaranteed {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        ref quote_signer,
        provider_id,
        ..
    } = *registered;
    let Facility {
        ref series,
        series_id,
        facility_id,
        ref grant,
        ..
    } = *facility;
    let stream_head = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"streamHead","streamID":hex::encode(streamed.stream_id)}),
    );
    let stream: StreamState =
        serde_json::from_value(stream_head["result"]["stream"].clone()).unwrap();
    let mut guarantee = GuaranteeCommitment {
        operation_id: id(seeds.operation),
        guarantee_id: id(seeds.guarantee),
        request_id: id(seeds.request),
        provider_id,
        series_id,
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        credit_decision_id: None,
        backing: aethel_core::GuaranteeBacking {
            rail_id: aethel_defmi_host::defmi_rail_id(),
            facility_id,
            hold_id: hold.hold_id,
        },
        coverage_commitment: hold.coverage.commitment(),
        loss_layer: LossLayer::FirstLoss,
        guarantee_terms_digest: id(seeds.terms),
        claim_policy_digest: series.series.policy.claim_policy_digest,
        proof_digest: Some(id(seeds.proof)),
        valid_until: grant.valid_until,
        nonce: id(seeds.nonce),
        signature: Vec::new(),
        status: GuaranteeStatus::Available,
        bound_issuance_id: None,
    };
    sign_artifact(
        &mut guarantee,
        &provider_fixture::signer(&quote_signer),
        &streamed.artifact_key,
    )
    .unwrap();
    let guarantee_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelGuarantee",
        json!({"request":wire(&guarantee)}),
        guarantee.statement().unwrap(),
        true,
    );
    Guaranteed {
        guarantee,
        coverage: hold.coverage,
        guarantee_receipt,
    }
}
