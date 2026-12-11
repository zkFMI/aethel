use super::accounts::Accounts;
use super::guarantee::Guaranteed;
use super::network::Network;
use super::provider::StreamRegistered;
use super::registry::Registered;
use super::{frost_sign, id, state_root, submit, wire, Balance};
use aethel_defmi_host::collateral::GuaranteeFunding;
use aethel_defmi_host::onchain_servicing::{prove_amount, AmountPurpose};
use aethel_provider_sdk::{sign_provider_statement, test_support as provider_fixture};
use defmi::notes::{RecoverySlot, Wallet};
use rand_core::OsRng;
use serde_json::{json, Value};

pub struct Funded {
    pub guarantor_recovery_wallet: Wallet,
    pub recovery_slot: RecoverySlot,
    pub funding_receipt: Value,
    /// The funding account once the coverage has left it for the escrow.
    pub source_after: Balance,
}

/// Move the guarantee's coverage from the guarantor's funding account into
/// the guarantee's own escrow, and name the note key its recovery will go to.
/// `source` is the funding account as it stands, so a second guarantee funded
/// from the same account starts from what the first one left.
pub fn fund_guarantee(
    net: &Network,
    registered: &Registered,
    accounts: &Accounts,
    streamed: &StreamRegistered,
    guaranteed: &Guaranteed,
    source: Balance,
    operation: u8,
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
        ..
    } = *accounts;
    let Guaranteed {
        ref guarantee,
        coverage,
        ..
    } = *guaranteed;
    let artifact_key = &streamed.artifact_key;
    let mut note_rng = OsRng;

    let guarantor_recovery_wallet = Wallet::new(&mut note_rng);
    let recovery_slot = RecoverySlot::new(&guarantor_recovery_wallet.address, &mut note_rng);
    let funding_before_root = state_root(client);
    let funding = GuaranteeFunding {
        operation_id: id(operation),
        guarantee_id: guarantee.guarantee_id,
        source_handle,
        source_sequence: source.sequence,
        source_before: source.funds.commitment(),
        recovery_slot: recovery_slot.clone(),
    };
    let funding_statement = funding.statement().unwrap();
    let funding_consent = funding
        .owner_message(
            funding_before_root,
            guarantee.coverage_commitment,
            guarantee.backing.hold_id,
        )
        .unwrap();
    let source_after = source.debited(coverage);
    let source_proof = prove_amount(
        AmountPurpose::FundingBalance {
            statement: funding_statement,
        },
        source_after.funds.value,
        source_after.funds.blinding,
    )
    .unwrap();
    let funding_coverage_proof = prove_amount(
        AmountPurpose::FundingCoverage {
            statement: funding_statement,
        },
        coverage.value,
        coverage.blinding,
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
        source_after,
    }
}
