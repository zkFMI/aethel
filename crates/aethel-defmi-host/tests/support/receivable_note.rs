//! In-memory fixtures for genuine CSD-authorized native notes.
//!
//! The caller submits each returned `NoteIssuance` through the ordinary
//! `defmivm.issueNote` RPC. This helper does not submit transactions, write
//! private material to disk, or modify VM state.

use curve25519_dalek::scalar::Scalar;
use defmi::{
    note_chain::{NoteIssuance, NoteOutput},
    notes::{NoteLedger, Opening, Wallet},
};
use ed25519_dalek::{Signature, SigningKey};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zkfmi_crypto::traits::Signer as HybridSigner;
use zkfmi_zk::pedersen::Pedersen;

pub struct IssuedHolderNote {
    pub issuance: NoteIssuance,
    pub output: NoteOutput,
    pub wallet: Wallet,
    pub opening: Opening,
}

/// All note material stays in process memory. `ledger` contains every note in
/// `notes`, so any holder's proof builder can use the same canonical ring.
pub struct CsdNoteFixtureSet {
    pub ledger: NoteLedger,
    pub notes: Vec<IssuedHolderNote>,
}

impl CsdNoteFixtureSet {
    pub fn outputs(&self) -> Vec<NoteOutput> {
        self.notes.iter().map(|note| note.output.clone()).collect()
    }
}

/// Construct real Ed25519 + ML-DSA-65 CSD attestations for ordinary native
/// `NoteIssuance` objects, while retaining each recipient wallet/opening in
/// memory for the follow-up constrained spend proof.
///
/// `proof_digests` must come from the caller's CSD test evidence, one per
/// amount. The helper does not invent or persist issuance provenance.
#[allow(clippy::too_many_arguments)]
pub fn issue_notes<R: RngCore + CryptoRng>(
    asset_id: [u8; 32],
    issuer_id: [u8; 32],
    amount_bits: usize,
    values: &[u64],
    proof_digests: &[[u8; 32]],
    issued_at: u64,
    ed25519_signer: &SigningKey,
    pq_signer: &dyn HybridSigner,
    rng: &mut R,
) -> Result<CsdNoteFixtureSet, String> {
    if asset_id == [0; 32]
        || issuer_id == [0; 32]
        || issued_at == 0
        || values.is_empty()
        || values.len() != proof_digests.len()
        || ![8, 16, 32, 64].contains(&amount_bits)
        || proof_digests.contains(&[0; 32])
    {
        return Err("CSD note fixture dimensions or identifiers are invalid".into());
    }
    if values
        .iter()
        .any(|value| *value == 0 || (amount_bits < 64 && *value >= (1_u64 << amount_bits)))
    {
        return Err("CSD note amount is outside the selected native range".into());
    }

    let key = Pedersen::new(b"qomm:defmi:v1");
    let mut ledger = NoteLedger::new(key.clone(), amount_bits);
    let mut notes = Vec::with_capacity(values.len());
    for (index, (value, proof_digest)) in values.iter().zip(proof_digests).enumerate() {
        let wallet = Wallet::new(rng);
        let blinding = Scalar::random(&mut *rng);
        let note = ledger
            .build_note(
                &wallet.address,
                *value,
                key.commit_u64(*value, &blinding),
                &blinding,
                rng,
            )
            .map_err(str::to_string)?;
        let opening = Opening {
            value: *value,
            blinding,
            serial: wallet.serial(&note.ephemeral),
        };
        let output = NoteOutput::from_note(&note, asset_id, [0; 32])?;
        let operation_id = fresh_id(rng);
        let issuance_nonce = fresh_id(rng);
        let unsigned = NoteIssuance {
            operation_id,
            issuance_nonce,
            issuer_id,
            issued_at,
            output: output.clone(),
            proof_digest: *proof_digest,
            issuer_signature: Signature::from_bytes(&[0; 64]),
            issuer_pq_signature: vec![0; 3309],
        };
        let issuance = unsigned.sign_issuer(ed25519_signer, pq_signer)?;
        ledger.add(note);
        notes.push(IssuedHolderNote {
            issuance,
            output,
            wallet,
            opening,
        });
        let _ = index;
    }
    Ok(CsdNoteFixtureSet { ledger, notes })
}

fn fresh_id<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
    loop {
        let mut value = [0; 32];
        rng.fill_bytes(&mut value);
        if value != [0; 32] {
            return value;
        }
    }
}

/// Stable fixture digest for caller-owned test evidence. It identifies a
/// CSD-signed test issuance; it is not a production-source proof.
pub fn fixture_evidence_digest(label: &[u8], asset_id: [u8; 32], value: u64) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"AETHEL:TEST:CSD-NOTE-EVIDENCE:v1")
        .chain_update((label.len() as u64).to_be_bytes())
        .chain_update(label)
        .chain_update(asset_id)
        .chain_update(value.to_be_bytes())
        .finalize()
        .into()
}
