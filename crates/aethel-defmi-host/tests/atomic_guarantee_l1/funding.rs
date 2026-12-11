use super::accounts::Accounts;
use super::facility::Facility;
use super::guarantee::Guaranteed;
use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{frost_sign, id, rpc, submit, wire};
use aethel_defmi_host::collateral::GuaranteeFunding;
use aethel_defmi_host::onchain_servicing::{prove_amount, AmountPurpose};
use aethel_provider_sdk::{sign_provider_statement, test_support as provider_fixture};
use curve25519_dalek::scalar::Scalar;
use defmi::notes::{RecoverySlot, Wallet};
use rand_core::OsRng;
use serde_json::{json, Value};

pub struct Funded {
    pub guarantor_recovery_wallet: Wallet,
    pub recovery_slot: RecoverySlot,
    pub funding_receipt: Value,
}

pub fn fund_guarantee(
    net: &Network,
    registered: &Registered,
    accounts: &Accounts,
    streamed: &StreamRegistered,
    facility: &Facility,
    guaranteed: &Guaranteed,
) -> Funded {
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
    let Accounts {
        ref owner_keys,
        ref owner_public,
        source_handle,
        ref source_account,
        ..
    } = *accounts;
    let Facility {
        credit_hold_id,
        coverage_blinding,
        coverage_commitment,
        ..
    } = *facility;
    let artifact_key = &streamed.artifact_key;
    let guarantee = &guaranteed.guarantee;
    let mut note_rng = OsRng;

    let guarantor_recovery_wallet = Wallet::new(&mut note_rng);
    let recovery_slot = RecoverySlot::new(&guarantor_recovery_wallet.address, &mut note_rng);
    let funding_before_root = hex::decode(
        rpc(client, "defmivm.stateRoot", json!({}))["stateRoot"]
            .as_str()
            .unwrap(),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let funding = GuaranteeFunding {
        operation_id: id(0x7f),
        guarantee_id: guarantee.guarantee_id,
        source_handle,
        source_sequence: 0,
        source_before: source_account.commitment,
        recovery_slot: recovery_slot.clone(),
    };
    let funding_statement = funding.statement().unwrap();
    let funding_consent = funding
        .owner_message(funding_before_root, coverage_commitment, credit_hold_id)
        .unwrap();
    let source_delta_blinding = Scalar::from(45u64) - coverage_blinding;
    let source_proof = prove_amount(
        AmountPurpose::FundingBalance {
            statement: funding_statement,
        },
        30,
        source_delta_blinding,
    )
    .unwrap();
    let funding_coverage_proof = prove_amount(
        AmountPurpose::FundingCoverage {
            statement: funding_statement,
        },
        100,
        coverage_blinding,
    )
    .unwrap();
    let funding_owner_signature = frost_sign(&owner_keys, &owner_public, &funding_consent)
        .serialize()
        .unwrap();
    let funding_provider_signature = sign_provider_statement(
        &provider_fixture::signer(&quote_signer),
        &artifact_key,
        &provider_id,
        &funding_consent,
    )
    .unwrap();
    let funding_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAethelGuaranteeFunding",
        json!({
            "request":wire(&funding),
            "sourceProof":wire(&source_proof),
            "coverageProof":wire(&funding_coverage_proof),
            "ownerSignature":wire(&funding_owner_signature),
            "providerSignature":wire(&funding_provider_signature)
        }),
        funding_statement,
        true,
    );
    Funded {
        guarantor_recovery_wallet,
        recovery_slot,
        funding_receipt,
    }
}
