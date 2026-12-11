use super::network::Network;
use super::registry::Registered;
use super::{frost_key_packages, id, submit};
use aethel_zkpi::frost;
use curve25519_dalek::scalar::Scalar;
use defmi::facility::AccountOpening;
use defmi::notes::Wallet;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zkfmi_zk::pedersen::Pedersen;

pub struct Accounts {
    pub owner_keys: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pub owner_public: frost::keys::PublicKeyPackage,
    pub source_handle: [u8; 32],
    pub pedersen: Pedersen,
    pub source_account: AccountOpening,
    pub creditor_account: AccountOpening,
    pub collection_account: AccountOpening,
    pub source_account_receipt: Value,
    pub creditor_account_receipt: Value,
    pub collection_account_receipt: Value,
}

pub fn open_accounts(net: &Network, registered: &Registered) -> Accounts {
    let Network {
        peers,
        keys,
        authorizer,
        ..
    } = net;
    let client = &peers[0];
    let Registered { cash_asset_id, .. } = *registered;
    let mut note_rng = OsRng;

    let (frost_shares, owner_public) = aethel_zkpi::deal_quorum(7, 3, &mut OsRng).unwrap();
    let owner_keys = frost_key_packages(frost_shares);
    let source_handle: [u8; 32] = owner_public
        .verifying_key()
        .serialize()
        .unwrap()
        .try_into()
        .unwrap();
    let creditor_wallet = Wallet::new(&mut note_rng);
    let pedersen = Pedersen::new(b"qomm:defmi:v1");
    let account = |handle, amount: u64, blinding: u64, nonce| AccountOpening {
        handle,
        asset_id: cash_asset_id,
        commitment: pedersen
            .commit(&Scalar::from(amount), &Scalar::from(blinding))
            .compress()
            .to_bytes(),
        issuance_nonce: nonce,
    };
    let source_account = account(source_handle, 130, 45, id(0x45));
    let creditor_account = account(
        creditor_wallet.address.spend.compress().to_bytes(),
        10,
        46,
        id(0x47),
    );
    let collection_account = account(id(0x48), 0, 47, id(0x49));
    let open_account = |opening: &AccountOpening| json!({"opening":{"handle":hex::encode(opening.handle),"assetID":hex::encode(opening.asset_id),"commitment":hex::encode(opening.commitment),"issuanceNonce":hex::encode(opening.issuance_nonce)}});
    let source_account_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAccount",
        open_account(&source_account),
        source_account.statement().unwrap(),
        false,
    );
    let creditor_account_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAccount",
        open_account(&creditor_account),
        creditor_account.statement().unwrap(),
        false,
    );
    let collection_account_receipt = submit(
        client,
        &authorizer,
        &keys,
        "defmivm.issueAccount",
        open_account(&collection_account),
        collection_account.statement().unwrap(),
        false,
    );
    Accounts {
        owner_keys,
        owner_public,
        source_handle,
        pedersen,
        source_account,
        creditor_account,
        collection_account,
        source_account_receipt,
        creditor_account_receipt,
        collection_account_receipt,
    }
}
