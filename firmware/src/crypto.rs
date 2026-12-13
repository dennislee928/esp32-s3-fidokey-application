//! Crypto helpers: SHA-256, HMAC, AES-256-CBC (zero IV, PIN protocol 1), P-256 keys.

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Hardware RNG (esp-hal `Rng`, fed by the TRNG source) as a rand_core 0.6 CSPRNG.
pub struct HwRng(pub esp_hal::rng::Rng);

impl rand_core::RngCore for HwRng {
    fn next_u32(&mut self) -> u32 {
        self.0.random()
    }
    fn next_u64(&mut self) -> u64 {
        ((self.0.random() as u64) << 32) | self.0.random() as u64
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.read(dest);
        Ok(())
    }
}
impl rand_core::CryptoRng for HwRng {}

impl HwRng {
    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0u8; N];
        self.0.read(&mut b);
        b
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// AES-256-CBC with an all-zero IV, in place. `data` must be a multiple of 16 bytes.
pub fn aes_cbc_encrypt(key: &[u8; 32], data: &mut [u8]) {
    let c = Aes256::new(GenericArray::from_slice(key));
    let mut prev = [0u8; 16];
    for blk in data.chunks_mut(16) {
        for i in 0..16 {
            blk[i] ^= prev[i];
        }
        c.encrypt_block(GenericArray::from_mut_slice(blk));
        prev.copy_from_slice(blk);
    }
}

pub fn aes_cbc_decrypt(key: &[u8; 32], data: &mut [u8]) {
    let c = Aes256::new(GenericArray::from_slice(key));
    let mut prev = [0u8; 16];
    for blk in data.chunks_mut(16) {
        let mut cur = [0u8; 16];
        cur.copy_from_slice(blk);
        c.decrypt_block(GenericArray::from_mut_slice(blk));
        for i in 0..16 {
            blk[i] ^= prev[i];
        }
        prev = cur;
    }
}

/// Credential IDs are `nonce(16) || HMAC(master, "id" || rpIdHash || nonce)[..16]`;
/// the private key is re-derived from the master secret, so nothing is stored per credential.
pub fn make_cred_id(master: &[u8; 32], rp_id_hash: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let tag = hmac(master, &[b"id", rp_id_hash, nonce]);
    let mut id = [0u8; 32];
    id[..16].copy_from_slice(nonce);
    id[16..].copy_from_slice(&tag[..16]);
    id
}

/// Returns the nonce if `id` was issued by this key for this RP.
pub fn check_cred_id(master: &[u8; 32], rp_id_hash: &[u8; 32], id: &[u8]) -> Option<[u8; 16]> {
    if id.len() != 32 {
        return None;
    }
    let nonce: [u8; 16] = id[..16].try_into().ok()?;
    let tag = hmac(master, &[b"id", rp_id_hash, &nonce]);
    ct_eq(&tag[..16], &id[16..]).then_some(nonce)
}

pub fn cred_key(master: &[u8; 32], rp_id_hash: &[u8; 32], nonce: &[u8; 16]) -> SigningKey {
    let mut ctr = 0u8;
    loop {
        let k = hmac(master, &[b"key", rp_id_hash, nonce, &[ctr]]);
        if let Ok(sk) = SigningKey::from_slice(&k) {
            return sk;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Uncompressed P-256 public key coordinates.
pub fn pub_xy(vk: &p256::PublicKey) -> ([u8; 32], [u8; 32]) {
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    let ep = vk.to_encoded_point(false);
    let mut x = [0u8; 32];
    let mut y = [0u8; 32];
    x.copy_from_slice(ep.x().expect("x"));
    y.copy_from_slice(ep.y().expect("y"));
    (x, y)
}
