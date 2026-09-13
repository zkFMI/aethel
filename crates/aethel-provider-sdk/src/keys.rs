//! The key a provider signs artifacts with, in either of two suites.
//!
//! The default suite is a single Ed25519 key: the provider's `public_key`,
//! with a key id, a version that counts rotations, and a validity window.
//! With the `hybrid` feature the record may instead be a zkfmi-crypto
//! `KeyRecord`, an Ed25519 + ML-DSA-65 pair in which both halves must sign.
//! The zkFMI host requires the hybrid form because it matches the record to
//! the participant registry's quantum-resistant key; a deployment without
//! zkFMI uses the Ed25519 form and links nothing from the zkFMI organisation.
//!
//! Whatever the suite, the message signed is domain-separated over the
//! provider id, the key record without its lifecycle fields, the purpose and
//! the statement, so a signature made under one key, one purpose or one
//! provider never verifies under another.

use serde::{Deserialize, Serialize};

use aethel_types::{digest, is_verifying_key, valid_window, Commitment, Identifier, MAX_UNIX_TIME};

use crate::ProviderError;

#[cfg(feature = "hybrid")]
use zkfmi_crypto::{
    hybrid::signature::HybridVerifier,
    key::{KeyPurpose, KeyRecord},
    suite::{Suite, SuiteId},
    traits::Verifier,
};

/// The closed hybrid provider wire suite; both components are always required.
#[cfg(feature = "hybrid")]
pub const PROVIDER_SIGNATURE_SUITE: Suite = Suite::new(SuiteId::Ed25519MlDsa65);

const ED25519_ARTIFACT_DOMAIN: &[u8] = b"AETHEL:PROVIDER-ED25519-ARTIFACT:v1";
#[cfg(feature = "hybrid")]
const HYBRID_ARTIFACT_DOMAIN: &[u8] = b"AETHEL:PROVIDER-HYBRID-ARTIFACT:v2";

/// What a signature is for. A rotation possession proof is never accepted
/// as an artifact signature, and the reverse.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningPurpose {
    Attestation,
    KeyRotation,
}

#[cfg(feature = "hybrid")]
impl SigningPurpose {
    fn hybrid(self) -> KeyPurpose {
        match self {
            Self::Attestation => KeyPurpose::Attestation,
            Self::KeyRotation => KeyPurpose::KeyRotation,
        }
    }
}

/// The record of one provider signing key generation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactKey {
    /// The provider's Ed25519 `public_key` alone.
    Ed25519 {
        key_id: String,
        key_version: u32,
        not_before: u64,
        not_after: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revoked_at: Option<u64>,
    },
    /// A zkfmi-crypto hybrid record whose classical half is `public_key`.
    #[cfg(feature = "hybrid")]
    Hybrid(KeyRecord),
}

impl ArtifactKey {
    pub fn key_id(&self) -> &str {
        match self {
            Self::Ed25519 { key_id, .. } => key_id,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.key_id.as_str(),
        }
    }

    pub fn key_version(&self) -> u32 {
        match self {
            Self::Ed25519 { key_version, .. } => *key_version,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.key_version,
        }
    }

    pub fn revoked_at(&self) -> Option<u64> {
        match self {
            Self::Ed25519 { revoked_at, .. } => *revoked_at,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.revoked_at,
        }
    }

    /// The quantum-resistant half of a hybrid record; `None` for Ed25519.
    pub fn pq_public_key(&self) -> Option<&[u8]> {
        match self {
            Self::Ed25519 { .. } => None,
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.public_key.get(32..),
        }
    }

    /// The full public key the suite signs with: the classical key for
    /// Ed25519, the concatenated pair for hybrid.
    pub fn public_key(&self, classical: &[u8; 32]) -> Vec<u8> {
        match self {
            Self::Ed25519 { .. } => classical.to_vec(),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record.public_key.clone(),
        }
    }

    /// Well formed on its own: a purpose-appropriate record with a valid
    /// window and no rotation proof (rotation is proved by signing).
    pub fn validate(&self) -> Result<(), ProviderError> {
        match self {
            Self::Ed25519 {
                key_id,
                key_version,
                not_before,
                not_after,
                revoked_at,
            } => {
                if key_id.is_empty()
                    || key_id.len() > 128
                    || key_id.chars().any(char::is_control)
                    || *key_version == 0
                    || !valid_window(*not_before, *not_after)
                    || revoked_at.is_some_and(|at| at == 0 || at > MAX_UNIX_TIME)
                {
                    return Err(ProviderError::InvalidProviderKey);
                }
                Ok(())
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => {
                record
                    .validate()
                    .map_err(|_| ProviderError::InvalidProviderKey)?;
                if record.suite != PROVIDER_SIGNATURE_SUITE
                    || record.purpose != KeyPurpose::Attestation
                    || record.rotation_proof.is_some()
                {
                    return Err(ProviderError::InvalidProviderKey);
                }
                let classical: [u8; 32] = record.public_key[..32]
                    .try_into()
                    .map_err(|_| ProviderError::InvalidProviderKey)?;
                if !is_verifying_key(&classical) {
                    return Err(ProviderError::InvalidProviderKey);
                }
                Ok(())
            }
        }
    }

    /// The record belongs to this provider: its classical half is
    /// `classical`, and (hybrid) its participant is `participant_id`.
    pub fn bound_to(&self, classical: &[u8; 32], participant_id: &Identifier) -> bool {
        match self {
            Self::Ed25519 { .. } => {
                let _ = participant_id;
                is_verifying_key(classical)
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => {
                record.public_key[..32] == classical[..]
                    && record.participant_id.as_str() == aethel_types::id_key(participant_id)
            }
        }
    }

    /// Live at `now`: inside the window and not revoked.
    pub fn valid_at(&self, now: u64) -> Result<(), ProviderError> {
        match self {
            Self::Ed25519 {
                not_before,
                not_after,
                revoked_at,
                ..
            } => {
                if now < *not_before || now > *not_after || revoked_at.is_some_and(|at| now >= at) {
                    return Err(ProviderError::InvalidProviderKey);
                }
                Ok(())
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => record
                .valid_at(now)
                .map_err(|_| ProviderError::InvalidProviderKey),
        }
    }

    /// `next` may replace `self`: same suite, the next version, and no
    /// component or id reused from `self`.
    pub fn valid_successor(&self, next: &Self) -> bool {
        match (self, next) {
            (
                Self::Ed25519 {
                    key_version,
                    key_id,
                    ..
                },
                Self::Ed25519 {
                    key_version: next_version,
                    key_id: next_id,
                    ..
                },
            ) => key_version.checked_add(1) == Some(*next_version) && key_id != next_id,
            #[cfg(feature = "hybrid")]
            (Self::Hybrid(current), Self::Hybrid(next)) => {
                current.key_version.checked_add(1) == Some(next.key_version)
                    && current.participant_id == next.participant_id
                    && current.key_id != next.key_id
                    && current.public_key[32..] != next.public_key[32..]
            }
            #[cfg(feature = "hybrid")]
            _ => false,
        }
    }

    /// `true` when `other` reuses a component of `self` that a rotation must
    /// retire: the key id, or (hybrid) the quantum-resistant half.
    pub fn shares_component(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Ed25519 { key_id, .. },
                Self::Ed25519 {
                    key_id: other_id, ..
                },
            ) => key_id == other_id,
            #[cfg(feature = "hybrid")]
            (Self::Hybrid(current), Self::Hybrid(other)) => {
                current.key_id == other.key_id || current.public_key[32..] == other.public_key[32..]
            }
            #[cfg(feature = "hybrid")]
            _ => false,
        }
    }

    /// The message a signature covers. Lifecycle fields are excluded so
    /// archived integrity survives retirement and revocation.
    pub(crate) fn message(
        &self,
        provider_id: &Identifier,
        purpose: SigningPurpose,
        statement: &Commitment,
    ) -> Result<Commitment, ProviderError> {
        self.validate()?;
        match self {
            Self::Ed25519 {
                key_id,
                key_version,
                not_before,
                not_after,
                ..
            } => Ok(digest(
                ED25519_ARTIFACT_DOMAIN,
                &(
                    provider_id,
                    key_id,
                    key_version,
                    not_before,
                    not_after,
                    purpose,
                    statement,
                ),
            )?),
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => {
                let mut binding = record.clone();
                binding.revoked_at = None;
                binding.rotation_proof = None;
                // The hybrid message keeps its v2 form; the purpose is bound
                // by the hybrid suite's own purpose tag.
                Ok(digest(
                    HYBRID_ARTIFACT_DOMAIN,
                    &(provider_id, binding, statement),
                )?)
            }
        }
    }

    /// Verifies `signature` over the statement under this record, for the
    /// provider whose classical key is `classical`.
    pub fn verify(
        &self,
        classical: &[u8; 32],
        provider_id: &Identifier,
        purpose: SigningPurpose,
        statement: &Commitment,
        signature: &[u8],
    ) -> Result<(), ProviderError> {
        let message = self.message(provider_id, purpose, statement)?;
        match self {
            Self::Ed25519 { .. } => {
                aethel_types::verify_key_signature(classical, &message, signature)
                    .map_err(|_| ProviderError::InvalidSignature)
            }
            #[cfg(feature = "hybrid")]
            Self::Hybrid(record) => {
                if record.public_key[..32] != classical[..] {
                    return Err(ProviderError::InvalidProviderKey);
                }
                HybridVerifier
                    .verify(purpose.hybrid(), &record.public_key, &message, signature)
                    .map_err(|_| ProviderError::InvalidSignature)
            }
        }
    }
}

/// A handle that signs under one [`ArtifactKey`]. The Ed25519 form wraps a
/// signing key; the hybrid form wraps a zkfmi-crypto signer with its enrolled
/// record. Never derive quantum-resistant secret material from a public
/// classical key.
pub trait ArtifactSigner {
    /// The full public key this signer produces signatures for.
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, purpose: SigningPurpose, message: &Commitment)
        -> Result<Vec<u8>, ProviderError>;
}

impl ArtifactSigner for ed25519_dalek::SigningKey {
    fn public_key(&self) -> Vec<u8> {
        self.verifying_key().to_bytes().to_vec()
    }

    fn sign(&self, _: SigningPurpose, message: &Commitment) -> Result<Vec<u8>, ProviderError> {
        use ed25519_dalek::Signer;
        Ok(Signer::sign(self, message).to_bytes().to_vec())
    }
}

#[cfg(feature = "hybrid")]
impl ArtifactSigner for zkfmi_crypto::hybrid::signature::HybridSigner {
    fn public_key(&self) -> Vec<u8> {
        zkfmi_crypto::traits::Signer::public_key(self)
    }

    fn sign(
        &self,
        purpose: SigningPurpose,
        message: &Commitment,
    ) -> Result<Vec<u8>, ProviderError> {
        if zkfmi_crypto::traits::Signer::suite(self) != PROVIDER_SIGNATURE_SUITE {
            return Err(ProviderError::InvalidProviderKey);
        }
        zkfmi_crypto::traits::Signer::sign(self, purpose.hybrid(), message)
            .map_err(|_| ProviderError::InvalidSignature)
    }
}

/// Signs a provider statement with `signer` under `key`, checking that the
/// signer's public key is the record's.
pub fn sign_provider_statement(
    signer: &dyn ArtifactSigner,
    key: &ArtifactKey,
    provider_id: &Identifier,
    statement: &Commitment,
) -> Result<Vec<u8>, ProviderError> {
    let public = signer.public_key();
    let classical: [u8; 32] = public
        .get(..32)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ProviderError::InvalidProviderKey)?;
    if key.public_key(&classical) != public {
        return Err(ProviderError::InvalidProviderKey);
    }
    let message = key.message(provider_id, SigningPurpose::Attestation, statement)?;
    signer.sign(SigningPurpose::Attestation, &message)
}
