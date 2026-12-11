use super::guarantee::Guaranteed;
use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{id, now, rpc, submit, wire};
use aethel_core::{DefaultAttestation, StreamTransition};
use aethel_defmi_host::onchain_servicing::{
    prove_amount, AmountPurpose, CreditorReceipt, ServicingAction, ServicingCommand, ShortfallProof,
};
use aethel_provider_sdk::{
    sign_artifact, sign_provider_statement, test_support as provider_fixture, StreamState,
    StreamStatus,
};
use serde_json::{json, Value};
use std::time::Duration;

pub struct Serviced {
    pub servicing_receipt: Value,
    pub payment_receipt: Value,
    pub assessment_receipt: Value,
    pub assessment: aethel_defmi_host::onchain_servicing::Assessment,
    pub assessed_at: u64,
    pub transition_receipt: Value,
    pub default: DefaultAttestation,
    pub default_receipt: Value,
}

pub fn service_to_default(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    guaranteed: &Guaranteed,
) -> Serviced {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        provider_id,
        ref quote_signer,
        ..
    } = *registered;
    let StreamRegistered {
        ref artifact_key,
        ref service_terms,
        stream_id,
        due_blinding,
        paid_blinding,
        paid_commitment,
        ..
    } = *streamed;
    let due_proof = guaranteed.due_proof.clone();

    let register_servicing = ServicingCommand {
        operation_id: id(0x59),
        action: ServicingAction::Register {
            terms: service_terms.clone(),
            due_proofs: vec![due_proof],
        },
    };
    let servicing_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelServicing",
        json!({"request":wire(&register_servicing)}),
        register_servicing.statement().unwrap(),
        true,
    );
    let payment = CreditorReceipt {
        stream_id,
        installment: 1,
        source_id: id(0x5a),
        amount: paid_commitment,
    };
    let payment_statement = payment.statement(service_terms.digest().unwrap()).unwrap();
    let payment_signature = sign_provider_statement(
        &provider_fixture::signer(&quote_signer),
        &artifact_key,
        &provider_id,
        &payment_statement,
    )
    .unwrap();
    let payment_proof = prove_amount(
        AmountPurpose::CreditorReceipt {
            statement: payment_statement,
        },
        60,
        paid_blinding,
    )
    .unwrap();
    let post_payment = ServicingCommand {
        operation_id: id(0x5b),
        action: ServicingAction::Post {
            receipt: payment,
            signature: payment_signature,
            proof: payment_proof,
        },
    };
    let payment_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelServicing",
        json!({"request":wire(&post_payment)}),
        post_payment.statement().unwrap(),
        true,
    );
    while now() <= service_terms.installments[0].due_at {
        std::thread::sleep(Duration::from_millis(100));
    }
    let assessed_at = now();
    let shortfall_blinding = due_blinding - paid_blinding;
    let shortfall_proof = prove_amount(
        AmountPurpose::Shortfall {
            terms: service_terms.digest().unwrap(),
            installment: 1,
            evaluated_at: assessed_at,
            paid: paid_commitment,
        },
        39,
        shortfall_blinding,
    )
    .unwrap();
    let assess_default = ServicingCommand {
        operation_id: id(0x5c),
        action: ServicingAction::Assess {
            stream: stream_id,
            evaluated_at: assessed_at,
            shortfalls: vec![ShortfallProof {
                installment: 1,
                proof: shortfall_proof,
            }],
        },
    };
    let assessment_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelServicing",
        json!({"request":wire(&assess_default)}),
        assess_default.statement().unwrap(),
        true,
    );

    let service_snapshot = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"servicing","streamID":hex::encode(stream_id)}),
    );
    let assessment: aethel_defmi_host::onchain_servicing::Assessment =
        serde_json::from_value(service_snapshot["result"]["book"]["currentAssessment"].clone())
            .unwrap();
    let assessed_at = assessment.evaluated_at;
    let stream_head = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"streamHead","streamID":hex::encode(stream_id)}),
    );
    let latest_stream: StreamState =
        serde_json::from_value(stream_head["result"]["stream"].clone()).unwrap();
    assert_eq!(
        stream_head["result"]["streamRoot"],
        hex::encode(latest_stream.root().unwrap()),
        "streamHead root must match the returned stream state"
    );
    let mut defaulted_stream = latest_stream.clone();
    defaulted_stream.event_root = assessment.event_digest;
    defaulted_stream.as_of = assessed_at;
    defaulted_stream.version += 1;
    defaulted_stream.status = StreamStatus::Defaulted;
    let mut transition = StreamTransition {
        operation_id: id(0x62),
        attestor_provider_id: provider_id,
        before_state_root: latest_stream.root().unwrap(),
        after_state: defaulted_stream.clone(),
        source_evidence_digest: assessment.event_digest,
        proof_digest: Some(id(0x63)),
        signature: Vec::new(),
    };
    sign_artifact(
        &mut transition,
        &provider_fixture::signer(&quote_signer),
        &artifact_key,
    )
    .unwrap();
    let transition_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelStreamTransition",
        json!({"request":wire(&transition)}),
        transition.statement().unwrap(),
        true,
    );
    let mut default = DefaultAttestation {
        operation_id: id(0x64),
        attestation_id: id(0x65),
        provider_id,
        stream_id,
        stream_state_version: defaulted_stream.version,
        stream_state_root: defaulted_stream.root().unwrap(),
        event_digest: assessment.event_digest,
        reason_digest: assessment.reason_digest,
        observed_at: assessed_at,
        signature: Vec::new(),
    };
    sign_artifact(
        &mut default,
        &provider_fixture::signer(&quote_signer),
        &artifact_key,
    )
    .unwrap();
    let default_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelDefault",
        json!({"request":wire(&default)}),
        default.statement().unwrap(),
        true,
    );
    Serviced {
        servicing_receipt,
        payment_receipt,
        assessment_receipt,
        assessment,
        assessed_at,
        transition_receipt,
        default,
        default_receipt,
    }
}
