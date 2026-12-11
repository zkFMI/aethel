use super::network::Network;
use super::{id, purpose_key, submit, wire};
use defmi::facility::{AssetDefinition, AssetKind};
use defmi::participant::{
    ParticipantKeys, ParticipantRecord, ParticipantRole, ParticipantStatus, PurposeKey,
    RegisterParticipant, RegistryConfiguration,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub struct Registered {
    pub participant_id: [u8; 32],
    pub quote: PurposeKey,
    pub quote_signer: ed25519_dalek::SigningKey,
    pub provider_id: [u8; 32],
    pub cash_asset_id: [u8; 32],
    pub receivable_asset_id: [u8; 32],
    pub registry_receipt: Value,
    pub participant_receipt: Value,
    pub cash_asset_receipt: Value,
    pub receivable_asset_receipt: Value,
}

pub fn register(net: &Network) -> Registered {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];

    let (admin, _) = purpose_key(0x31);
    let (settlement, _) = purpose_key(0x32);
    let (quote, quote_signer) = purpose_key(0x33);
    let (mpc, _) = purpose_key(0x34);
    let (emergency, _) = purpose_key(0x35);
    let participant_id = id(0x36);
    let registry = RegistryConfiguration {
        operation_id: id(0x38),
        domain_id: id(0x39),
        template_digest: id(0x3a),
        schema_digest: id(0x3b),
        template_version: 1,
    };
    let registry_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueParticipantRegistry",
        json!({"configuration":{
            "operationID":hex::encode(registry.operation_id),
            "domainID":hex::encode(registry.domain_id),
            "templateDigest":hex::encode(registry.template_digest),
            "schemaDigest":hex::encode(registry.schema_digest),
            "templateVersion":registry.template_version
        }}),
        registry.statement().unwrap(),
        false,
    );
    let participant = RegisterParticipant {
        operation_id: id(0x3c),
        participant: ParticipantRecord {
            participant_id,
            legal_entity_credential_commitment: id(0x3d),
            credential_issuer_id: id(0x3e),
            credential_scheme_digest: id(0x3f),
            jurisdiction: "JP".into(),
            roles: BTreeSet::from([
                ParticipantRole::StreamAttestor,
                ParticipantRole::Servicer,
                ParticipantRole::CreditAssessor,
                ParticipantRole::Guarantor,
                ParticipantRole::LiquidityProvider,
                ParticipantRole::CredentialIssuer,
            ]),
            keys: ParticipantKeys {
                admin,
                settlement,
                quote: quote.clone(),
                mpc_input: mpc,
                emergency,
            },
            policy_digest: id(0x40),
            valid_from: 1,
            valid_until: 4_102_444_800,
            sequence: 0,
            status: ParticipantStatus::Active,
        },
    };
    let mut participant_record = wire(&participant.participant);
    let participant_record_object = participant_record.as_object_mut().unwrap();
    let participant_id_field = participant_record_object.remove("participantId").unwrap();
    participant_record_object.insert("participantID".into(), participant_id_field);
    participant_record_object.remove("sequence");
    participant_record_object.remove("status");
    let credential_issuer_id_field = participant_record_object
        .remove("credentialIssuerId")
        .unwrap();
    participant_record_object.insert("credentialIssuerID".into(), credential_issuer_id_field);
    let participant_keys = participant_record_object
        .get_mut("keys")
        .and_then(Value::as_object_mut)
        .expect("serialized participant keys must be an object");
    for key in ["admin", "settlement", "quote", "mpcInput", "emergency"] {
        let pq_public_key = participant_keys
            .get_mut(key)
            .and_then(Value::as_object_mut)
            .and_then(|purpose| purpose.get_mut("pqPublicKey"))
            .expect("each participant purpose key has a PQ public key");
        let bytes = pq_public_key
            .as_array()
            .expect("serialized PQ public key must be a byte array")
            .iter()
            .map(|byte| byte.as_u64().expect("PQ public key byte") as u8)
            .collect::<Vec<_>>();
        *pq_public_key = json!(hex::encode(bytes));
    }
    let participant_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueParticipant",
        json!({"registration":{
            "operationID":hex::encode(participant.operation_id),
            "participant":participant_record
        }}),
        participant.statement().unwrap(),
        false,
    );
    let provider_id = id(0x4c);
    let cash_asset_id = id(0x41);
    let cash_asset = AssetDefinition {
        asset_id: cash_asset_id,
        code: "TESTCASH".into(),
        kind: AssetKind::Cash,
        decimals: 0,
        terms_digest: id(0x42),
    };
    let cash_asset_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAsset",
        json!({"asset":{"assetID":hex::encode(cash_asset.asset_id),"code":cash_asset.code,"kind":"cash","decimals":cash_asset.decimals,"termsDigest":hex::encode(cash_asset.terms_digest)}}),
        cash_asset.statement().unwrap(),
        false,
    );
    let receivable_asset_id = id(0x43);
    let receivable_asset = AssetDefinition {
        asset_id: receivable_asset_id,
        code: "TESTREC".into(),
        kind: AssetKind::Security,
        decimals: 0,
        terms_digest: id(0x44),
    };
    let receivable_asset_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAsset",
        json!({"asset":{"assetID":hex::encode(receivable_asset.asset_id),"code":receivable_asset.code,"kind":"security","decimals":receivable_asset.decimals,"termsDigest":hex::encode(receivable_asset.terms_digest)}}),
        receivable_asset.statement().unwrap(),
        false,
    );
    Registered {
        participant_id,
        quote,
        quote_signer,
        provider_id,
        cash_asset_id,
        receivable_asset_id,
        registry_receipt,
        participant_receipt,
        cash_asset_receipt,
        receivable_asset_receipt,
    }
}
