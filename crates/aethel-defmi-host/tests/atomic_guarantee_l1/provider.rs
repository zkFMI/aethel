use super::accounts::Accounts;
use super::network::Network;
use super::registry::Registered;
use super::{id, now, submit, wire, Opened};
use aethel_core::GuaranteeAuthority;
use aethel_defmi_host::onchain_servicing::{CollectionTerms, Installment};
use aethel_provider_sdk::{
    sign_artifact, test_support as provider_fixture, ProviderCapability, ProviderDefinition,
    ProviderStatus, RegisterProvider, RegisterStream, StreamState, StreamStatus,
};
use defmi::facility::{GuarantorDefinition, GuarantorKind};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub struct StreamRegistered {
    pub guarantor_id: [u8; 32],
    pub guarantor: GuarantorDefinition,
    pub guarantor_receipt: Value,
    pub artifact_key: aethel_provider_sdk::ArtifactKey,
    pub provider_receipt: Value,
    pub stream_id: [u8; 32],
    /// What the contract's one installment is due for.
    pub due: Opened,
    /// The payment the borrower makes before the due date.
    pub first_receipt: Opened,
    pub service_terms: CollectionTerms,
    pub stream_receipt: Value,
}

pub fn register_stream(
    net: &Network,
    registered: &Registered,
    accounts: &Accounts,
) -> StreamRegistered {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered {
        participant_id,
        ref quote,
        ref quote_signer,
        provider_id,
        cash_asset_id,
        ..
    } = *registered;
    let Accounts {
        ref collection_account,
        ..
    } = *accounts;

    let guarantor_id = id(0x4a);
    let guarantor = GuarantorDefinition {
        guarantor_id,
        kind: GuarantorKind::CreditProvider,
        name: "Isolated Aethel guarantor".into(),
        public_key: quote.public_key,
        pq_public_key: quote.pq_public_key.clone(),
        risk_policy_digest: id(0x4b),
    };
    let guarantor_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueGuarantor",
        json!({"guarantor":{"guarantorID":hex::encode(guarantor.guarantor_id),"kind":"credit_provider",
          "name":guarantor.name,"publicKey":hex::encode(guarantor.public_key),
          "pqPublicKey":hex::encode(&guarantor.pq_public_key),"riskPolicyDigest":hex::encode(guarantor.risk_policy_digest)}}),
        guarantor.statement().unwrap(),
        false,
    );
    let artifact_key = provider_fixture::key_record(&quote_signer, participant_id, 1);
    let provider = RegisterProvider {
        operation_id: id(0x4d),
        provider: ProviderDefinition {
            provider_id,
            participant_id,
            capabilities: BTreeSet::from([
                ProviderCapability::StreamAttestor,
                ProviderCapability::Servicer,
                ProviderCapability::CreditAssessor,
                ProviderCapability::Guarantor,
                ProviderCapability::LiquidityProvider,
                ProviderCapability::CredentialIssuer,
            ]),
            public_key: quote_signer.verifying_key().to_bytes(),
            artifact_key: artifact_key.clone(),
            policy_registry_digest: id(0x4e),
            guarantee_authority: Some(GuaranteeAuthority {
                rail_id: aethel_defmi_host::defmi_rail_id(),
                authority_id: guarantor_id,
            }),
            valid_from: 1,
            valid_until: 4_102_444_800,
            sequence: 0,
            status: ProviderStatus::Active,
            retired_keys: Vec::new(),
        },
    };
    let provider_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelProvider",
        json!({"request":wire(&provider)}),
        provider.statement().unwrap(),
        true,
    );

    let stream_id = id(0x4f);
    let due = Opened::new(100, 50);
    let first_receipt = Opened::new(60, 51);
    let due_commitment = due.commitment();
    let paid_commitment = first_receipt.commitment();
    let service_terms = CollectionTerms {
        stream_id,
        commercial_terms_digest: id(0x50),
        creditor_provider: provider_id,
        installments: vec![Installment {
            due_at: now() + 120,
            collection_handle: collection_account.handle,
            due_commitment,
        }],
        grace_seconds: 0,
        cure_seconds: 0,
        default_after_missed: 1,
    };
    let stream_amount = due_commitment;
    let mut stream = RegisterStream {
        operation_id: id(0x51),
        attestor_provider_id: provider_id,
        state: StreamState {
            stream_id,
            kind_digest: id(0x52),
            payer_commitment: defmi::cross_domain::handle_commitment(&id(0x53)),
            payee_commitment: defmi::cross_domain::handle_commitment(&id(0x54)),
            settlement_asset_id: cash_asset_id,
            source_domain_digest: id(0x55),
            terms_digest: service_terms.digest().unwrap(),
            event_root: id(0x56),
            accrued_commitment: stream_amount,
            paid_commitment,
            eligible_commitment: stream_amount,
            pledged_commitment: [0; 32],
            as_of: now(),
            version: 1,
            status: StreamStatus::Active,
        },
        source_evidence_digest: id(0x57),
        proof_digest: Some(id(0x58)),
        signature: Vec::new(),
    };
    sign_artifact(
        &mut stream,
        &provider_fixture::signer(&quote_signer),
        &artifact_key,
    )
    .unwrap();
    let stream_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelStream",
        json!({"request":wire(&stream)}),
        stream.statement().unwrap(),
        true,
    );
    StreamRegistered {
        guarantor_id,
        guarantor,
        guarantor_receipt,
        artifact_key,
        provider_receipt,
        stream_id,
        due,
        first_receipt,
        service_terms,
        stream_receipt,
    }
}
