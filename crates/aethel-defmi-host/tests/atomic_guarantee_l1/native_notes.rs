//! Ordinary CSD note issuance and DeCCP cash-lock transactions for the live
//! guarantee acceptance test. The caller supplies its normal quorum/RPC
//! submitter; this module only builds cryptographic transaction contents.

pub use crate::support::receivable_note::CsdNoteFixtureSet;
use crate::support::receivable_note::IssuedHolderNote;
use crate::wire;
use aethel_defmi_host::collateral::CashLock;
use defmi::note_chain::CsdIssuerDefinition;
use defmi::note_chain::NoteOutput;
use defmi_avalanche_vm::application_note::ReceivableSpend;
use ed25519_dalek::SigningKey;
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const CAPITAL_LOCK_DOMAIN: &[u8] = b"AETHEL-DECCP:CCP-CAPITAL-LOCK:v1";
const DEFAULT_FUND_LOCK_DOMAIN: &[u8] = b"AETHEL-DECCP:DEFAULT-FUND-LOCK:v1";

/// Native lock tag used by the DeCCP clearing-book capital check.
pub fn capital_lock_tag() -> [u8; 32] {
    Sha256::digest(CAPITAL_LOCK_DOMAIN).into()
}

/// Native lock tag used by the DeCCP member default-fund check.
pub fn default_fund_lock_tag(participant_id: [u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DEFAULT_FUND_LOCK_DOMAIN);
    hash.update(participant_id);
    hash.finalize().into()
}

/// CSD identity used for both the issuer registration transaction and the
/// hybrid signatures on every issued native note. The PQ key is deterministically
/// derived from this in-memory Ed25519 test key and is never persisted.
pub struct CsdIssuerKeys {
    pub definition: CsdIssuerDefinition,
    pub ed25519: SigningKey,
}

impl CsdIssuerKeys {
    pub fn new<R: RngCore + CryptoRng>(
        permitted_asset_ids: &[[u8; 32]],
        now: u64,
        valid_until: u64,
        rng: &mut R,
    ) -> Result<Self, String> {
        let mut assets = permitted_asset_ids.to_vec();
        assets.sort_unstable();
        assets.dedup();
        if assets.is_empty() || assets.contains(&[0; 32]) {
            return Err("CSD issuer needs registered nonzero asset identifiers".into());
        }
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let ed25519 = SigningKey::from_bytes(&seed);
        let pq = zkfmi_crypto::test_support::entity_pq_signer(&seed);
        let pq_public_key = zkfmi_crypto::traits::Signer::public_key(&pq);
        let issuer_id = fresh_id(rng);
        let definition = CsdIssuerDefinition {
            issuer_id,
            code: format!("AETHEL-CSD-{}", hex::encode(&issuer_id[..4])),
            jurisdiction: "JP".into(),
            operator_entity_commitment: fresh_id(rng),
            public_key: ed25519.verifying_key().to_bytes(),
            pq_public_key,
            permitted_asset_ids: assets,
            policy_digest: fresh_id(rng),
            valid_from: now.max(1),
            valid_until,
        };
        definition.body()?;
        Ok(Self {
            definition,
            ed25519,
        })
    }

    /// Register the CSD with the ordinary quorum-authorized chain method.
    pub fn register<F>(&self, mut submit: F) -> Result<Value, String>
    where
        F: FnMut(&str, Value, [u8; 32]) -> Result<Value, String>,
    {
        let issuer = &self.definition;
        let body = json!({
            "issuerID": hex::encode(issuer.issuer_id),
            "code": issuer.code,
            "jurisdiction": issuer.jurisdiction,
            "operatorEntityCommitment": hex::encode(issuer.operator_entity_commitment),
            "publicKey": hex::encode(issuer.public_key),
            "pqPublicKey": hex::encode(&issuer.pq_public_key),
            "permittedAssetIDs": issuer.permitted_asset_ids.iter().map(hex::encode).collect::<Vec<_>>(),
            "policyDigest": hex::encode(issuer.policy_digest),
            "validFrom": issuer.valid_from,
            "validUntil": issuer.valid_until,
        });
        submit(
            "defmivm.issueCSDIssuer",
            json!({"issuer": body}),
            issuer.statement()?,
        )
    }

    pub fn pq_signer(&self) -> impl zkfmi_crypto::traits::Signer {
        zkfmi_crypto::test_support::entity_pq_signer(&self.ed25519.to_bytes())
    }
}

/// Submit each authentic Ed25519 + ML-DSA-65 CSD issuance using the standard
/// `defmivm.issueNote` method. Every note in the fixture set is submitted,
/// including ring decoys, so subsequent spends use canonical on-chain notes.
pub fn submit_csd_issuances<F>(
    fixtures: &CsdNoteFixtureSet,
    mut submit: F,
) -> Result<Vec<Value>, String>
where
    F: FnMut(&str, Value, [u8; 32]) -> Result<Value, String>,
{
    fixtures
        .notes
        .iter()
        .map(|note| {
            submit(
                "defmivm.issueNote",
                json!({"issuance": issuance_rpc(&note.issuance)}),
                note.issuance.statement()?,
            )
        })
        .collect()
}

/// Reissue one unlocked native cash note into the requested DeCCP capital or
/// participant default-fund lock, then register it through the real Aethel RPC.
/// The proof ring must contain every note that was CSD-issued with this cash
/// fixture (the designated input plus decoys); all ownership/opening data stays
/// in process memory.
#[allow(clippy::too_many_arguments)]
pub fn issue_cash_lock<F, R>(
    fixtures: &CsdNoteFixtureSet,
    input_index: usize,
    request: &CashLock,
    output_lock: [u8; 32],
    change_wallet: &defmi::notes::Wallet,
    now: u64,
    mut submit: F,
    rng: &mut R,
) -> Result<(Vec<NoteOutput>, NoteOutput, Value), String>
where
    F: FnMut(&str, Value, [u8; 32]) -> Result<Value, String>,
    R: RngCore + CryptoRng,
{
    let source = fixtures
        .notes
        .get(input_index)
        .ok_or("cash note index is absent")?;
    if request.input_note != source.output.note_id || request.asset_id != source.output.asset_id {
        return Err("cash lock request does not identify the selected CSD note".into());
    }
    if source.output.lock_id != [0; 32] || output_lock == [0; 32] {
        return Err("cash lock requires an unlocked input and nonzero lock tag".into());
    }
    if request.deadline <= now {
        return Err("cash lock deadline must be in the future".into());
    }
    let ring = fixtures.outputs();
    let intent = aethel_defmi_host::collateral::cash_lock_intent(request)?;
    let spend = ReceivableSpend::build(
        &fixtures.ledger,
        source.output.note_id,
        &ring,
        request.asset_id,
        [0; 32],
        output_lock,
        &source.opening,
        &[(change_wallet.address.clone(), source.opening.value)],
        intent,
        rng,
    )?;
    let statement = request.statement(&spend)?;
    let locked_output = spend
        .outputs
        .first()
        .cloned()
        .ok_or("cash lock spend did not build a locked note output")?;
    let receipt = submit(
        "defmivm.issueDeccpCashLock",
        json!({"request":wire(request), "spend":wire(&spend)}),
        statement,
    )?;
    Ok((ring, locked_output, receipt))
}

/// Return note data needed by the L1 claim proof without exposing a fabricated
/// output or modifying any ledger state.
pub fn receivable_material(
    fixtures: &CsdNoteFixtureSet,
    index: usize,
) -> Result<(&IssuedHolderNote, Vec<NoteOutput>), String> {
    let note = fixtures
        .notes
        .get(index)
        .ok_or("receivable note index is absent")?;
    Ok((note, fixtures.outputs()))
}

fn issuance_rpc(issuance: &defmi::note_chain::NoteIssuance) -> Value {
    json!({
        "operationID": hex::encode(issuance.operation_id),
        "issuanceNonce": hex::encode(issuance.issuance_nonce),
        "issuerID": hex::encode(issuance.issuer_id),
        "issuedAt": issuance.issued_at,
        "output": note_output_rpc(&issuance.output),
        "proofDigest": hex::encode(issuance.proof_digest),
        "issuerSignature": hex::encode(issuance.issuer_signature.to_bytes()),
        "issuerPqSignature": hex::encode(&issuance.issuer_pq_signature),
    })
}

fn note_output_rpc(output: &NoteOutput) -> Value {
    json!({
        "noteID": hex::encode(output.note_id),
        "assetID": hex::encode(output.asset_id),
        "oneTime": hex::encode(output.one_time),
        "valueCommitment": hex::encode(output.value_commitment),
        "ephemeral": hex::encode(output.ephemeral),
        "encryptedOpening": output.encrypted_opening,
        "lockID": hex::encode(output.lock_id),
    })
}

fn fresh_id<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
    loop {
        let mut value = [0u8; 32];
        rng.fill_bytes(&mut value);
        if value != [0; 32] {
            return value;
        }
    }
}
