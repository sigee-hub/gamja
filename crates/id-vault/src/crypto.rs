//! Envelope encryption (`AES-256-GCM`), `UnsealProvider`, per-tenant DEK hierarchy
//! (`ShardedTtlClockCache`), and verified binary envelope codecs.

pub use crate::shamir::{ShamirShare, shamir_reconstruct, shamir_split};
use crate::tables::VaultStore;
use base64::{Engine, engine::general_purpose::STANDARD};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
    cache::ShardedTtlClockCache,
    crypto::ct_eq_32,
    time::now_ms,
};
use parking_lot::RwLock;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

const ENVELOPE_CODEC_VERSION: u16 = 1;
const KMS_CODEC_VERSION: u16 = 1;
pub(crate) const MAX_ENVELOPE_BYTES: usize = 8 * 1024 * 1024;
const DEK_CACHE_CAP: usize = 1024;
const DEK_CACHE_TTL: Duration = Duration::from_secs(300);

const PK_SYS_UNSEAL: &str = "SYS#UNSEAL";
const SK_META: &str = "META";
const PK_TENANT_DEK_PREFIX: &str = "DEK#";

/// Sealed AEAD envelope stored in `_gamja.vault.*`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEnvelope {
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl Encode for SealedEnvelope {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_u32_be(self.key_version);
        w.write_bytes(&self.nonce);
        w.write_bytes_u32(
            &self.ciphertext,
            MAX_ENVELOPE_BYTES,
            "ciphertext",
            Endian::Big,
        )
    }
}

impl Decode for SealedEnvelope {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let key_version = r.read_u32_be()?;
        let nonce = r.read_bytes::<12>()?;
        let ciphertext = r
            .read_bytes_u32(MAX_ENVELOPE_BYTES, "ciphertext", Endian::Big)?
            .to_vec();
        Ok(Self {
            key_version,
            nonce,
            ciphertext,
        })
    }
}

pub fn encode_sealed_envelope(env: &SealedEnvelope) -> Result<Vec<u8>> {
    encode_sealed_frame(
        Magic::IdVaultSealedEnvelope.as_bytes(),
        ENVELOPE_CODEC_VERSION,
        Endian::Big,
        16 + env.ciphertext.len(),
        env,
    )
}

pub fn decode_sealed_envelope(bytes: &[u8]) -> Result<SealedEnvelope> {
    decode_sealed_frame(
        bytes,
        Magic::IdVaultSealedEnvelope.as_bytes(),
        ENVELOPE_CODEC_VERSION,
        Endian::Big,
        "id-vault sealed envelope",
    )
}

/// Self-identifying AWS KMS ciphertext wire format embedding `key_id` + `key_version`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsCiphertext {
    pub key_id: String,
    pub key_version: u32,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl Encode for KmsCiphertext {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_str_u16(&self.key_id, 256, "key_id", Endian::Big)?;
        w.write_u32_be(self.key_version);
        w.write_bytes(&self.nonce);
        w.write_bytes_u32(
            &self.ciphertext,
            MAX_ENVELOPE_BYTES,
            "ciphertext",
            Endian::Big,
        )
    }
}

impl Decode for KmsCiphertext {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        let key_id = r.read_str_u16(256, "key_id", Endian::Big)?.to_owned();
        if key_id.is_empty() {
            return Err(Error::corruption("empty KMS ciphertext key_id"));
        }
        let key_version = r.read_u32_be()?;
        let nonce = r.read_bytes::<12>()?;
        let ciphertext = r
            .read_bytes_u32(MAX_ENVELOPE_BYTES, "ciphertext", Endian::Big)?
            .to_vec();
        Ok(Self {
            key_id,
            key_version,
            nonce,
            ciphertext,
        })
    }
}

pub fn encode_kms_ciphertext(blob: &KmsCiphertext) -> Result<Vec<u8>> {
    encode_sealed_frame(
        Magic::IdVaultKmsCiphertext.as_bytes(),
        KMS_CODEC_VERSION,
        Endian::Big,
        32 + blob.key_id.len() + blob.ciphertext.len(),
        blob,
    )
}

pub fn decode_kms_ciphertext(bytes: &[u8]) -> Result<KmsCiphertext> {
    decode_sealed_frame(
        bytes,
        Magic::IdVaultKmsCiphertext.as_bytes(),
        KMS_CODEC_VERSION,
        Endian::Big,
        "id-vault KMS ciphertext",
    )
}

pub fn csprng_bytes<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut out = Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut()).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    Ok(out)
}

/// Both wire formats seal in one allocation. Keep the staging bytes under
/// a wipe guard until authentication succeeds and only ciphertext remains.
pub(crate) fn seal_payload(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    key_error: &'static str,
    seal_error: &'static str,
) -> Result<([u8; 12], Vec<u8>)> {
    let unbound =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::backend_message(key_error))?;
    let aead = LessSafeKey::new(unbound);
    let nonce_bytes = csprng_bytes::<12>()?;
    let nonce = Nonce::assume_unique_for_key(*nonce_bytes);
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + AES_256_GCM.tag_len()));
    buf.extend_from_slice(plaintext);
    let capacity = buf.capacity();
    aead.seal_in_place_append_tag(nonce, Aad::from(aad), &mut *buf)
        .map_err(|_| Error::backend_message(seal_error))?;
    debug_assert_eq!(
        buf.capacity(),
        capacity,
        "AEAD tag must fit the staging buffer"
    );
    Ok((*nonce_bytes, std::mem::take(&mut *buf)))
}

pub fn seal_aead(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    key_version: u32,
) -> Result<Vec<u8>> {
    let (nonce, ciphertext) = seal_payload(key, aad, plaintext, "AEAD key", "AEAD seal failed")?;
    encode_sealed_envelope(&SealedEnvelope {
        key_version,
        nonce,
        ciphertext,
    })
}

pub fn open_aead(key: &[u8; 32], aad: &[u8], envelope_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let env = decode_sealed_envelope(envelope_bytes)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, key).map_err(|_| Error::backend_message("AEAD key"))?;
    let aead = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(env.nonce);
    let mut buf = Zeroizing::new(env.ciphertext);
    let plain = aead
        .open_in_place(nonce, Aad::from(aad), buf.as_mut_slice())
        .map_err(|_| Error::Unauthorized)?;
    let plain_len = plain.len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Canonical secret AAD: `tenant || 0x00 || path || 0x00 || version_be`.
pub fn secret_aad(tenant: &str, path: &str, version: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(tenant.len() + path.len() + 10);
    out.extend_from_slice(tenant.as_bytes());
    out.push(0);
    out.extend_from_slice(path.as_bytes());
    out.push(0);
    out.extend_from_slice(&version.to_be_bytes());
    out
}

// ---------------------------------------------------------------------------
// UnsealProvider & KeyHierarchy
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealMetaRecord {
    pub initialized: bool,
    pub auto_unseal: bool,
    pub threshold: u8,
    pub total_shares: u8,
    pub kek_check: [u8; 32],
    pub wrapped_root_kek_b64: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealStatus {
    pub initialized: bool,
    pub sealed: bool,
    pub auto_unseal: bool,
    pub threshold: u8,
    pub total_shares: u8,
    pub progress: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredTenantDek {
    tenant: String,
    version: u32,
    wrapped_dek_b64: String,
    created_at_ms: u64,
}

/// Pluggable unseal mechanism (`AutoUnseal` or `Shamir` threshold recovery).
pub trait UnsealProvider: Send + Sync {
    fn mode_auto_unseal(&self) -> bool;
    fn threshold(&self) -> u8;
    fn total_shares(&self) -> u8;
    fn auto_unseal_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>>;
}

/// Auto-unseal provider backed by a 32-byte wrap key held in memory (`Zeroizing`).
pub struct StaticAutoUnseal {
    wrap_key: Zeroizing<[u8; 32]>,
}

impl StaticAutoUnseal {
    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self {
            wrap_key: Zeroizing::new(key),
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let bytes = if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            model::hex::decode_array_exact::<32>(trimmed, "invalid 64-hex auto-unseal key")?
        } else {
            let decoded = STANDARD
                .decode(trimmed)
                .map_err(|_| Error::InvalidArgument("invalid base64 auto-unseal key".into()))?;
            let arr: [u8; 32] = decoded.try_into().map_err(|_| {
                Error::InvalidArgument("auto-unseal key must decode to 32 bytes".into())
            })?;
            arr
        };
        Ok(Self::from_bytes(bytes))
    }
}

impl UnsealProvider for StaticAutoUnseal {
    fn mode_auto_unseal(&self) -> bool {
        true
    }
    fn threshold(&self) -> u8 {
        1
    }
    fn total_shares(&self) -> u8 {
        1
    }
    fn auto_unseal_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        Ok(Some(self.wrap_key.clone()))
    }
}

/// Shamir `k-of-n` unseal provider; starts `Sealed` until `k` shares are submitted.
pub struct ShamirUnsealProvider {
    pub threshold: u8,
    pub total_shares: u8,
}

impl ShamirUnsealProvider {
    pub fn new(threshold: u8, total_shares: u8) -> Result<Self> {
        if threshold == 0 || threshold > total_shares {
            return Err(Error::InvalidArgument(
                "invalid Shamir threshold/shares".into(),
            ));
        }
        Ok(Self {
            threshold,
            total_shares,
        })
    }
}

impl UnsealProvider for ShamirUnsealProvider {
    fn mode_auto_unseal(&self) -> bool {
        false
    }
    fn threshold(&self) -> u8 {
        self.threshold
    }
    fn total_shares(&self) -> u8 {
        self.total_shares
    }
    fn auto_unseal_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        Ok(None)
    }
}

fn kek_check_digest(kek: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"gamja-id-vault-kek-check-v1");
    h.update(kek);
    *h.finalize().as_bytes()
}

/// Root KEK + per-tenant DEK hierarchy (`ShardedTtlClockCache`).
pub struct KeyHierarchy {
    store: VaultStore,
    provider: Arc<dyn UnsealProvider>,
    root_kek: RwLock<Option<Zeroizing<[u8; 32]>>>,
    pending_shares: RwLock<Vec<ShamirShare>>,
    dek_cache: ShardedTtlClockCache<String, Zeroizing<[u8; 32]>>,
}

impl KeyHierarchy {
    pub fn new(store: VaultStore, provider: Arc<dyn UnsealProvider>) -> Self {
        Self {
            store,
            provider,
            root_kek: RwLock::new(None),
            pending_shares: RwLock::new(Vec::new()),
            dek_cache: ShardedTtlClockCache::new(DEK_CACHE_CAP, DEK_CACHE_TTL),
        }
    }

    pub fn is_sealed(&self) -> bool {
        self.root_kek.read().is_none()
    }

    /// Initialize or auto-unseal on startup when `UnsealProvider` supports auto-unseal.
    pub fn try_bootstrap_auto_unseal(&self) -> Result<SealStatus> {
        let existing: Option<SealMetaRecord> =
            self.store
                .get_json(self.store.ids.vault_kms_audit, PK_SYS_UNSEAL, SK_META)?;
        if let Some(meta) = existing {
            if meta.auto_unseal
                && let Some(wrap_key) = self.provider.auto_unseal_key()?
                && let Some(wrapped_b64) = &meta.wrapped_root_kek_b64
            {
                let env_bytes = STANDARD
                    .decode(wrapped_b64)
                    .map_err(|_| Error::corruption("corrupt wrapped root KEK base64"))?;
                let raw_kek = open_aead(&wrap_key, b"root-kek-auto-unseal", &env_bytes)?;
                let mut arr = Zeroizing::new([0u8; 32]);
                if raw_kek.len() != 32 {
                    return Err(Error::corruption("wrapped root KEK length mismatch"));
                }
                arr.copy_from_slice(&raw_kek);
                if !ct_eq_32(&kek_check_digest(&arr), &meta.kek_check) {
                    return Err(Error::Unauthorized);
                }
                *self.root_kek.write() = Some(arr);
            }
            return self.status();
        }
        if let Some(wrap_key) = self.provider.auto_unseal_key()? {
            let root_kek = csprng_bytes::<32>()?;
            let wrapped = seal_aead(&wrap_key, b"root-kek-auto-unseal", root_kek.as_ref(), 1)?;
            let meta = SealMetaRecord {
                initialized: true,
                auto_unseal: true,
                threshold: 1,
                total_shares: 1,
                kek_check: kek_check_digest(&root_kek),
                wrapped_root_kek_b64: Some(STANDARD.encode(&wrapped)),
                created_at_ms: now_ms(),
            };
            self.store.put_json(
                self.store.ids.vault_kms_audit,
                PK_SYS_UNSEAL,
                SK_META,
                &meta,
                |_| {},
            )?;
            *self.root_kek.write() = Some(root_kek);
        }
        self.status()
    }

    /// Explicitly initialize Shamir `k-of-n` vault and return the one-time shares.
    pub fn init_shamir(&self, threshold: u8, shares: u8) -> Result<Vec<ShamirShare>> {
        if self
            .store
            .get_json::<SealMetaRecord>(self.store.ids.vault_kms_audit, PK_SYS_UNSEAL, SK_META)?
            .is_some()
        {
            return Err(Error::Conflict("vault already initialized".into()));
        }
        let root_kek = csprng_bytes::<32>()?;
        let out_shares = shamir_split(&root_kek, threshold, shares)?;
        let meta = SealMetaRecord {
            initialized: true,
            auto_unseal: false,
            threshold,
            total_shares: shares,
            kek_check: kek_check_digest(&root_kek),
            wrapped_root_kek_b64: None,
            created_at_ms: now_ms(),
        };
        self.store.put_json_if_absent(
            self.store.ids.vault_kms_audit,
            PK_SYS_UNSEAL,
            SK_META,
            &meta,
            |_| {},
        )?;
        *self.root_kek.write() = Some(root_kek);
        Ok(out_shares)
    }

    /// Submit one Shamir share; once `threshold` valid shares accumulate, unseal the vault.
    pub fn submit_unseal_share(&self, share: ShamirShare) -> Result<SealStatus> {
        let meta: SealMetaRecord = self
            .store
            .get_json(self.store.ids.vault_kms_audit, PK_SYS_UNSEAL, SK_META)?
            .ok_or_else(|| Error::InvalidArgument("vault is not initialized".into()))?;
        if !self.is_sealed() {
            return self.status();
        }
        let mut pending = self.pending_shares.write();
        if !pending.iter().any(|s| s.index == share.index) {
            pending.push(share);
        }
        if pending.len() >= meta.threshold as usize {
            let candidate = shamir_reconstruct(&pending[..meta.threshold as usize])?;
            if !ct_eq_32(&kek_check_digest(&candidate), &meta.kek_check) {
                pending.clear();
                return Err(Error::Unauthorized);
            }
            pending.clear();
            *self.root_kek.write() = Some(candidate);
        }
        drop(pending);
        self.status()
    }

    pub fn seal(&self) -> Result<SealStatus> {
        *self.root_kek.write() = None;
        self.pending_shares.write().clear();
        self.dek_cache.clear();
        self.status()
    }

    pub fn status(&self) -> Result<SealStatus> {
        let meta: Option<SealMetaRecord> =
            self.store
                .get_json(self.store.ids.vault_kms_audit, PK_SYS_UNSEAL, SK_META)?;
        Ok(match meta {
            Some(m) => SealStatus {
                initialized: m.initialized,
                sealed: self.is_sealed(),
                auto_unseal: m.auto_unseal,
                threshold: m.threshold,
                total_shares: m.total_shares,
                progress: self.pending_shares.read().len(),
            },
            None => SealStatus {
                initialized: false,
                sealed: true,
                auto_unseal: self.provider.mode_auto_unseal(),
                threshold: self.provider.threshold(),
                total_shares: self.provider.total_shares(),
                progress: 0,
            },
        })
    }

    pub fn require_root_kek(&self) -> Result<Zeroizing<[u8; 32]>> {
        self.root_kek
            .read()
            .clone()
            .ok_or_else(|| Error::ResourceExhausted("vault is sealed".into()))
    }

    /// Fetch or provision a tenant's 256-bit DEK (Root-KEK-wrapped in `_gamja.vault.kms_audit`,
    /// cached in `ShardedTtlClockCache`).
    pub fn tenant_dek(&self, tenant: &str) -> Result<Zeroizing<[u8; 32]>> {
        let root_kek = self.require_root_kek()?;
        if let Some(cached) = self.dek_cache.get(tenant) {
            return Ok(cached);
        }
        let pk = format!("{PK_TENANT_DEK_PREFIX}{tenant}");
        let aad = format!("tenant-dek\0{tenant}");
        if let Some(rec) =
            self.store
                .get_json::<StoredTenantDek>(self.store.ids.vault_kms_audit, &pk, SK_META)?
        {
            let env = STANDARD
                .decode(&rec.wrapped_dek_b64)
                .map_err(|_| Error::corruption("corrupt tenant DEK base64"))?;
            let raw = open_aead(&root_kek, aad.as_bytes(), &env)?;
            if raw.len() != 32 {
                return Err(Error::corruption("tenant DEK length mismatch"));
            }
            let mut dek = Zeroizing::new([0u8; 32]);
            dek.copy_from_slice(&raw);
            self.dek_cache.insert(tenant.to_owned(), dek.clone());
            return Ok(dek);
        }
        let dek = csprng_bytes::<32>()?;
        let wrapped = seal_aead(&root_kek, aad.as_bytes(), dek.as_ref(), 1)?;
        let rec = StoredTenantDek {
            tenant: tenant.to_owned(),
            version: 1,
            wrapped_dek_b64: STANDARD.encode(&wrapped),
            created_at_ms: now_ms(),
        };
        let _ = self.store.put_json_if_absent(
            self.store.ids.vault_kms_audit,
            &pk,
            SK_META,
            &rec,
            |_| {},
        );
        // Re-read in case of concurrent first-write race so all writers converge on the same DEK.
        let stored: StoredTenantDek = self
            .store
            .get_json(self.store.ids.vault_kms_audit, &pk, SK_META)?
            .ok_or_else(|| Error::backend_message("failed to persist tenant DEK"))?;
        let env = STANDARD
            .decode(&stored.wrapped_dek_b64)
            .map_err(|_| Error::corruption("corrupt tenant DEK base64"))?;
        let raw = open_aead(&root_kek, aad.as_bytes(), &env)?;
        let mut final_dek = Zeroizing::new([0u8; 32]);
        final_dek.copy_from_slice(&raw);
        self.dek_cache.insert(tenant.to_owned(), final_dek.clone());
        Ok(final_dek)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::{assert_codec_contract, assert_rejects_legacy_json};

    #[test]
    fn sealed_envelope_and_kms_ciphertext_codec_contracts() {
        let env = SealedEnvelope {
            key_version: 3,
            nonce: [7u8; 12],
            ciphertext: vec![1, 2, 3, 4, 5],
        };
        assert_codec_contract(&env, encode_sealed_envelope, decode_sealed_envelope);
        assert_rejects_legacy_json(decode_sealed_envelope);

        let kms = KmsCiphertext {
            key_id: "key-123".into(),
            key_version: 2,
            nonce: [9u8; 12],
            ciphertext: vec![10, 20, 30],
        };
        assert_codec_contract(&kms, encode_kms_ciphertext, decode_kms_ciphertext);
        assert_rejects_legacy_json(decode_kms_ciphertext);
    }

    #[test]
    fn shamir_split_and_reconstruct_roundtrip_and_rejects_bad_threshold() {
        let secret = [0x42u8; 32];
        let shares = shamir_split(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);
        let rec =
            shamir_reconstruct(&[shares[0].clone(), shares[2].clone(), shares[4].clone()]).unwrap();
        assert_eq!(*rec, secret);
        assert!(shamir_split(&secret, 4, 3).is_err());
        assert!(shamir_reconstruct(&[shares[0].clone(), shares[0].clone()]).is_err());
    }
}
