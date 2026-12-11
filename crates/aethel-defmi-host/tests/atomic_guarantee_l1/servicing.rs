//! The repayment side of a scenario, one step per function: register the
//! terms, post what the creditor received, prove the shortfall once the due
//! date has passed, mark the stream defaulted, and attest the default a claim
//! will name. A scenario with a single payment and a single claim runs them
//! straight through with `service_to_default`.

use super::guarantee::Cleared;
use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{id, issue, now, require_refusal, rpc, submit, wire, Opened};
use aethel_core::{DefaultAttestation, StreamTransition};
use aethel_defmi_host::onchain_servicing::{
    prove_amount, AmountPurpose, Assessment, CreditorReceipt, ServicingAction, ServicingCommand,
    ShortfallProof,
};
use aethel_provider_sdk::{
    sign_artifact, sign_provider_statement, test_support as provider_fixture, StreamState,
    StreamStatus,
};
use defmi::participant::{ParticipantControl, ParticipantControlKind};
use serde_json::{json, Value};
use std::time::Duration;

/// What every validator says of a provider-signed command once the signer's
/// DeFMI participant is suspended.
const SUSPENDED_REFUSAL: &str = "Aethel references an inactive DeFMI participant";

pub struct Serviced {
    pub servicing_receipt: Value,
    /// The creditor's receipt as the chain treated it while the creditor's
    /// participant was suspended: the suspension, the refusal each validator
    /// recorded, and the reactivation.
    pub suspended_payment: Value,
    pub payment_receipt: Value,
    pub assessment_receipt: Value,
    pub assessment: Assessment,
    pub assessed_at: u64,
    pub transition_receipt: Value,
    pub default: DefaultAttestation,
    pub default_receipt: Value,
}

/// Submit a servicing command and wait for the chain to accept it.
pub fn submit_command(net: &Network, command: &ServicingCommand) -> Value {
    submit(
        &net.peers[0],
        &net.authorizer,
        &net.keys,
        "defmivm.issueAethelServicing",
        json!({"request":wire(command)}),
        command.statement().unwrap(),
        true,
    )
}

/// Hand a servicing command to one validator without waiting for what
/// consensus does with it: the way to offer one the chain must refuse.
pub fn offer_command(net: &Network, command: &ServicingCommand) -> Value {
    issue(
        &net.peers[0],
        &net.authorizer,
        &net.keys,
        "defmivm.issueAethelServicing",
        json!({"request":wire(command)}),
        command.statement().unwrap(),
        true,
    )
}

/// The servicing book of the stream as one validator answers it.
pub fn servicing_snapshot(net: &Network, peer: usize, stream_id: [u8; 32]) -> Value {
    rpc(
        &net.peers[peer],
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"servicing","streamID":hex::encode(stream_id)}),
    )
}

/// Register the stream's repayment terms with the proof of the amount due.
pub fn register_terms(net: &Network, streamed: &StreamRegistered, cleared: &Cleared) -> Value {
    submit_command(
        net,
        &ServicingCommand {
            operation_id: id(0x59),
            action: ServicingAction::Register {
                terms: streamed.service_terms.clone(),
                due_proofs: vec![cleared.due_proof.clone()],
            },
        },
    )
}

/// The creditor's signed statement that it received `amount` toward the
/// installment. `source` names the payment it reports, so each payment needs
/// its own; `operation` names the command that posts it.
pub fn creditor_receipt(
    registered: &Registered,
    streamed: &StreamRegistered,
    amount: Opened,
    source: u8,
    operation: u8,
) -> ServicingCommand {
    let receipt = CreditorReceipt {
        stream_id: streamed.stream_id,
        installment: 1,
        source_id: id(source),
        amount: amount.commitment(),
    };
    let statement = receipt
        .statement(streamed.service_terms.digest().unwrap())
        .unwrap();
    let signature = sign_provider_statement(
        &provider_fixture::signer(&registered.quote_signer),
        &streamed.artifact_key,
        &registered.provider_id,
        &statement,
    )
    .unwrap();
    let proof = prove_amount(
        AmountPurpose::CreditorReceipt { statement },
        amount.value,
        amount.blinding,
    )
    .unwrap();
    ServicingCommand {
        operation_id: id(operation),
        action: ServicingAction::Post {
            receipt,
            signature,
            proof,
        },
    }
}

/// Post a creditor receipt and wait for the chain to count it.
pub fn post_receipt(net: &Network, receipt: &ServicingCommand) -> Value {
    submit_command(net, receipt)
}

/// The receipt is new work under the creditor's provider key, and that key
/// counts only while its DeFMI participant is active. A counted receipt is
/// never taken back, so the chain has to refuse it up front: suspend the
/// participant, offer the receipt, and require every validator's refusal
/// before reactivating.
fn refused_while_suspended(
    net: &Network,
    registered: &Registered,
    receipt: &ServicingCommand,
) -> Value {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let participant_id = registered.participant_id;
    let control = |operation: u8, kind: ParticipantControlKind| {
        let sequence = rpc(
            client,
            "defmivm.participant",
            json!({"participantID":hex::encode(participant_id)}),
        )["sequence"]
            .as_u64()
            .unwrap();
        let request = ParticipantControl {
            operation_id: id(operation),
            participant_id,
            expected_sequence: sequence,
            kind,
            reason_digest: id(0x92),
        };
        submit(
            client,
            &authorizer,
            &keys,
            "defmivm.issueParticipantControl",
            json!({"control":{
                "operationID":hex::encode(request.operation_id),
                "participantID":hex::encode(request.participant_id),
                "expectedSequence":request.expected_sequence,
                "kind":request.kind,
                "reasonDigest":hex::encode(request.reason_digest)
            }}),
            request.statement().unwrap(),
            false,
        )
    };
    let suspension_receipt = control(0x90, ParticipantControlKind::Suspend);
    let refused = require_refusal(
        peers,
        || offer_command(net, receipt),
        SUSPENDED_REFUSAL,
        "defmivm.issueAethelServicing under a suspended participant",
    );
    let reactivation_receipt = control(0x91, ParticipantControlKind::Activate);
    json!({
        "suspension":suspension_receipt,
        "refused":refused,
        "reactivation":reactivation_receipt,
    })
}

/// A shortfall can be proven only once the installment's due date is behind
/// the chain's clock.
pub fn wait_past_due(streamed: &StreamRegistered) {
    while now() <= streamed.service_terms.installments[0].due_at {
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub struct Assessed {
    pub receipt: Value,
    /// The assessment as the chain recorded it and still holds it current.
    pub assessment: Assessment,
}

/// The command that proves, as of now, that the installment is short of what
/// is due given everything `paid` toward it so far, with the time it names.
pub fn shortfall_assessment(
    streamed: &StreamRegistered,
    paid: Opened,
    operation: u8,
) -> (ServicingCommand, u64) {
    let evaluated_at = now();
    // The chain checks due - paid - 1 >= 0, which is a shortfall of at least
    // one unit.
    let short_of_due = streamed.due.minus(paid);
    let proof = prove_amount(
        AmountPurpose::Shortfall {
            terms: streamed.service_terms.digest().unwrap(),
            installment: 1,
            evaluated_at,
            paid: paid.commitment(),
        },
        short_of_due
            .value
            .checked_sub(1)
            .expect("a paid-up installment has no shortfall to prove"),
        short_of_due.blinding,
    )
    .unwrap();
    let command = ServicingCommand {
        operation_id: id(operation),
        action: ServicingAction::Assess {
            stream: streamed.stream_id,
            evaluated_at,
            shortfalls: vec![ShortfallProof {
                installment: 1,
                proof,
            }],
        },
    };
    (command, evaluated_at)
}

/// Prove that the installment is short of what is due, given everything
/// `paid` toward it so far, and read back the assessment the chain recorded.
/// A later payment or recovery makes that assessment stale; the creditor then
/// assesses again against the new total.
pub fn assess_shortfall(
    net: &Network,
    streamed: &StreamRegistered,
    paid: Opened,
    operation: u8,
) -> Assessed {
    let (command, evaluated_at) = shortfall_assessment(streamed, paid, operation);
    let receipt = submit_command(net, &command);
    let snapshot = servicing_snapshot(net, 0, streamed.stream_id);
    let assessment: Assessment =
        serde_json::from_value(snapshot["result"]["book"]["currentAssessment"].clone())
            .expect("the chain must hold the assessment it just accepted as current");
    assert_eq!(assessment.evaluated_at, evaluated_at);
    Assessed {
        receipt,
        assessment,
    }
}

pub struct Defaulted {
    pub transition_receipt: Value,
    /// The stream state the transition left: defaulted, at the assessment.
    pub stream: StreamState,
}

/// Move the stream to defaulted on the strength of the proven shortfall.
pub fn default_stream(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    assessment: &Assessment,
) -> Defaulted {
    let client = &net.peers[0];
    let stream_head = rpc(
        client,
        "defmivm.queryApplication",
        json!({"application":"aethel.v1","method":"streamHead","streamID":hex::encode(streamed.stream_id)}),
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
    defaulted_stream.as_of = assessment.evaluated_at;
    defaulted_stream.version += 1;
    defaulted_stream.status = StreamStatus::Defaulted;
    let mut transition = StreamTransition {
        operation_id: id(0x62),
        attestor_provider_id: registered.provider_id,
        before_state_root: latest_stream.root().unwrap(),
        after_state: defaulted_stream.clone(),
        source_evidence_digest: assessment.event_digest,
        proof_digest: Some(id(0x63)),
        signature: Vec::new(),
    };
    sign_artifact(
        &mut transition,
        &provider_fixture::signer(&registered.quote_signer),
        &streamed.artifact_key,
    )
    .unwrap();
    let transition_receipt = submit(
        client,
        &net.authorizer,
        &net.keys,
        "defmivm.issueAethelStreamTransition",
        json!({"request":wire(&transition)}),
        transition.statement().unwrap(),
        true,
    );
    Defaulted {
        transition_receipt,
        stream: defaulted_stream,
    }
}

/// The identifier seeds of one default attestation.
#[derive(Clone, Copy)]
pub struct AttestationSeeds {
    pub operation: u8,
    pub attestation: u8,
}
pub const FIRST_ATTESTATION: AttestationSeeds = AttestationSeeds {
    operation: 0x64,
    attestation: 0x65,
};

pub struct Attested {
    pub default: DefaultAttestation,
    pub receipt: Value,
}

/// Attest the default for the shortfall `assessment` proved, on the defaulted
/// stream state. A claim names one attestation, and the chain accepts the
/// claim only while that attestation names its current assessment.
pub fn attest_default(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    assessment: &Assessment,
    stream: &StreamState,
    seeds: AttestationSeeds,
) -> Attested {
    let mut default = DefaultAttestation {
        operation_id: id(seeds.operation),
        attestation_id: id(seeds.attestation),
        provider_id: registered.provider_id,
        stream_id: streamed.stream_id,
        stream_state_version: stream.version,
        stream_state_root: stream.root().unwrap(),
        event_digest: assessment.event_digest,
        reason_digest: assessment.reason_digest,
        observed_at: assessment.evaluated_at,
        signature: Vec::new(),
    };
    sign_artifact(
        &mut default,
        &provider_fixture::signer(&registered.quote_signer),
        &streamed.artifact_key,
    )
    .unwrap();
    let receipt = submit(
        &net.peers[0],
        &net.authorizer,
        &net.keys,
        "defmivm.issueAethelDefault",
        json!({"request":wire(&default)}),
        default.statement().unwrap(),
        true,
    );
    Attested { default, receipt }
}

/// One payment short of the amount due, then default: register the terms,
/// show that the receipt is refused while the creditor's participant is
/// suspended, post it for real, and after the due date prove the shortfall,
/// default the stream and attest the default.
pub fn service_to_default(
    net: &Network,
    registered: &Registered,
    streamed: &StreamRegistered,
    cleared: &Cleared,
) -> Serviced {
    let servicing_receipt = register_terms(net, streamed, cleared);
    let payment = creditor_receipt(registered, streamed, streamed.first_receipt, 0x5a, 0x5b);
    let suspended_payment = refused_while_suspended(net, registered, &payment);
    let payment_receipt = post_receipt(net, &payment);
    wait_past_due(streamed);
    let assessed = assess_shortfall(net, streamed, streamed.first_receipt, 0x5c);
    let defaulted = default_stream(net, registered, streamed, &assessed.assessment);
    let attested = attest_default(
        net,
        registered,
        streamed,
        &assessed.assessment,
        &defaulted.stream,
        FIRST_ATTESTATION,
    );
    Serviced {
        servicing_receipt,
        suspended_payment,
        payment_receipt,
        assessment_receipt: assessed.receipt,
        assessed_at: assessed.assessment.evaluated_at,
        assessment: assessed.assessment,
        transition_receipt: defaulted.transition_receipt,
        default: attested.default,
        default_receipt: attested.receipt,
    }
}
