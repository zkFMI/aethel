//! Public deterministic fixtures only. Never enroll these keys in production.
//! Seeds are explicit test inputs, never derived from a public classical key.
//!
//! `signer` and `key_record` follow the crate's suite: Ed25519 by default,
//! hybrid with the `hybrid` feature. `ed25519_signer` and `ed25519_key_record`
//! are always the Ed25519 forms, for tests that must not touch zkfmi-crypto.

use aethel_types::{id_key, Identifier, MAX_UNIX_TIME};
use ed25519_dalek::SigningKey;

use crate::{ArtifactKey, ArtifactSigner};

pub fn ed25519_signer(classical: &SigningKey) -> SigningKey {
    classical.clone()
}

pub fn ed25519_key_record(classical: &SigningKey, generation: u32) -> ArtifactKey {
    ArtifactKey::Ed25519 {
        key_id: format!(
            "aethel-provider-test-{}-{generation}",
            id_key(&classical.verifying_key().to_bytes())
        ),
        key_version: generation,
        not_before: 1,
        not_after: MAX_UNIX_TIME,
        revoked_at: None,
    }
}

#[cfg(not(feature = "hybrid"))]
pub fn signer(classical: &SigningKey) -> impl ArtifactSigner {
    ed25519_signer(classical)
}

#[cfg(not(feature = "hybrid"))]
pub fn key_record(
    classical: &SigningKey,
    _participant_id: Identifier,
    generation: u32,
) -> ArtifactKey {
    ed25519_key_record(classical, generation)
}

#[cfg(feature = "hybrid")]
pub fn signer(classical: &SigningKey) -> impl ArtifactSigner {
    hybrid_signer(classical)
}

#[cfg(feature = "hybrid")]
pub fn hybrid_signer(classical: &SigningKey) -> zkfmi_crypto::hybrid::signature::HybridSigner {
    use zkfmi_crypto::backend::{Ed25519Signer, MlDsa65Signer};
    // Separate publicly known fixture seed labels. This is not production KDF.
    let pq_seed = classical.to_bytes().map(|byte| byte.wrapping_add(73));
    zkfmi_crypto::hybrid::signature::HybridSigner::new(
        Ed25519Signer::from_seed(&classical.to_bytes()),
        MlDsa65Signer::from_seed(&pq_seed),
    )
}

#[cfg(feature = "hybrid")]
pub fn key_record(
    classical: &SigningKey,
    participant_id: Identifier,
    generation: u32,
) -> ArtifactKey {
    ArtifactKey::Hybrid(hybrid_key_record(classical, participant_id, generation))
}

#[cfg(feature = "hybrid")]
pub fn hybrid_key_record(
    classical: &SigningKey,
    participant_id: Identifier,
    generation: u32,
) -> zkfmi_crypto::key::KeyRecord {
    use zkfmi_crypto::key::{KeyId, KeyPurpose, KeyRecord, ParticipantId};
    let signer = hybrid_signer(classical);
    KeyRecord {
        participant_id: ParticipantId::new(id_key(&participant_id)).unwrap(),
        key_id: KeyId::new(format!(
            "aethel-provider-test-{}-{generation}",
            id_key(&classical.verifying_key().to_bytes())
        ))
        .unwrap(),
        suite: crate::PROVIDER_SIGNATURE_SUITE,
        key_version: generation,
        purpose: KeyPurpose::Attestation,
        public_key: zkfmi_crypto::traits::Signer::public_key(&signer),
        not_before: 1,
        not_after: MAX_UNIX_TIME,
        revoked_at: None,
        rotation_proof: None,
        dekyx_binding: None,
    }
}
