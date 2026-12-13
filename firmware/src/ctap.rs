//! CTAP 2.0 authenticator: getInfo, makeCredential, getAssertion, getNextAssertion,
//! clientPIN (PIN protocol 1) and reset.

use alloc::{vec, vec::Vec};
use embassy_time::{Duration, Instant};
use p256::ecdsa::{signature::Signer, Signature};

use crate::cbor::{self, bytes, int, text, Value};
use crate::crypto::{self, HwRng};
use crate::store::{self, Rk, State, Store, MAX_RETRIES, MAX_RK};

pub mod err {
    pub const INVALID_COMMAND: u8 = 0x01;
    pub const INVALID_PARAMETER: u8 = 0x02;
    pub const INVALID_LENGTH: u8 = 0x03;
    pub const INVALID_CBOR: u8 = 0x12;
    pub const MISSING_PARAMETER: u8 = 0x14;
    pub const CREDENTIAL_EXCLUDED: u8 = 0x19;
    pub const UNSUPPORTED_ALGORITHM: u8 = 0x26;
    pub const KEY_STORE_FULL: u8 = 0x28;
    pub const UNSUPPORTED_OPTION: u8 = 0x2B;
    pub const INVALID_OPTION: u8 = 0x2C;
    pub const KEEPALIVE_CANCEL: u8 = 0x2D;
    pub const NO_CREDENTIALS: u8 = 0x2E;
    pub const USER_ACTION_TIMEOUT: u8 = 0x2F;
    pub const NOT_ALLOWED: u8 = 0x30;
    pub const PIN_INVALID: u8 = 0x31;
    pub const PIN_BLOCKED: u8 = 0x32;
    pub const PIN_AUTH_INVALID: u8 = 0x33;
    pub const PIN_AUTH_BLOCKED: u8 = 0x34;
    pub const PIN_NOT_SET: u8 = 0x35;
    pub const PIN_REQUIRED: u8 = 0x36;
    pub const PIN_POLICY_VIOLATION: u8 = 0x37;
}

/// Fixed AAGUID identifying this firmware model.
pub const AAGUID: [u8; 16] = [
    0x7a, 0x1e, 0x5f, 0x0d, 0x3c, 0x9b, 0x4e, 0x21, 0x8d, 0x52, 0xe3, 0x2f, 0x1d, 0x0c, 0x0d, 0xe5,
];
pub const MIN_PIN_LEN: usize = 4;
const RESET_WINDOW: Duration = Duration::from_secs(10);
const NEXT_ASSERTION_TTL: Duration = Duration::from_secs(30);

/// Physical user presence (the BOOT button), with keepalives sent meanwhile.
pub trait Presence {
    async fn wait_up(&mut self) -> Result<(), u8>;
}

type R<T> = Result<T, u8>;

struct NextAssertion {
    rk_indices: Vec<usize>,
    idx: usize,
    rp_id_hash: [u8; 32],
    cdh: Vec<u8>,
    flags: u8,
    at: Instant,
}

pub struct Authenticator {
    store: Store,
    pub rng: HwRng,
    pub state: State,
    pub rks: Vec<Rk>,
    ka: p256::SecretKey,
    pin_token: [u8; 32],
    consecutive_fails: u8,
    boot: Instant,
    next: Option<NextAssertion>,
}

impl Authenticator {
    pub fn new(mut store: Store, mut rng: HwRng) -> Self {
        let state = match store.load_state() {
            Some(s) => s,
            None => {
                let s = State { master: rng.array(), pin_hash: None, retries: MAX_RETRIES, counter: 0 };
                store.save_state(&s);
                store.save_rks(&[]);
                s
            }
        };
        let rks = store.load_rks();
        let ka = p256::SecretKey::random(&mut rng);
        let pin_token = rng.array();
        Self { store, rng, state, rks, ka, pin_token, consecutive_fails: 0, boot: Instant::now(), next: None }
    }

    pub fn pin_set(&self) -> bool {
        self.state.pin_hash.is_some()
    }

    fn save(&mut self) {
        self.store.save_state(&self.state);
    }

    /// Erase everything: new master secret (invalidates all credentials), no PIN.
    pub fn wipe(&mut self) {
        self.state = State { master: self.rng.array(), pin_hash: None, retries: MAX_RETRIES, counter: 0 };
        self.rks.clear();
        self.store.save_state(&self.state);
        self.store.save_rks(&[]);
        self.regen_secrets();
        self.consecutive_fails = 0;
        self.next = None;
    }

    fn regen_secrets(&mut self) {
        self.ka = p256::SecretKey::random(&mut self.rng);
        self.pin_token = self.rng.array();
    }

    /// Sets a PIN directly (config console). Fails if the PIN violates policy.
    pub fn set_pin_plain(&mut self, pin: &[u8]) -> R<()> {
        check_pin_policy(pin)?;
        let h = crypto::sha256(pin);
        self.state.pin_hash = Some(h[..16].try_into().unwrap());
        self.state.retries = MAX_RETRIES;
        self.consecutive_fails = 0;
        self.save();
        self.regen_secrets();
        Ok(())
    }

    /// Verifies a PIN given in clear (config console), with the same retry rules.
    pub fn verify_pin_plain(&mut self, pin: &[u8]) -> R<()> {
        let h = crypto::sha256(pin);
        self.check_pin_hash(&h[..16])
    }

    // ------------------------------------------------------------------

    /// Handles one CTAPHID_CBOR request; returns status byte + CBOR body.
    pub async fn handle(&mut self, req: &[u8], up: &mut impl Presence) -> Vec<u8> {
        let Some((&cmd, body)) = req.split_first() else {
            return vec![err::INVALID_LENGTH];
        };
        if cmd != 0x08 {
            self.next = None;
        }
        let params = if body.is_empty() {
            Ok(Value::Map(Vec::new()))
        } else {
            cbor::decode(body).map_err(|_| err::INVALID_CBOR)
        };
        let res = match params {
            Err(e) => Err(e),
            Ok(p) if !p.is_map() => Err(err::INVALID_CBOR),
            Ok(p) => match cmd {
                0x01 => self.make_credential(&p, up).await,
                0x02 => self.get_assertion(&p, up).await,
                0x04 => Ok(self.get_info()),
                0x06 => self.client_pin(&p),
                0x07 => self.reset(up).await,
                0x08 => self.get_next_assertion(),
                _ => Err(err::INVALID_COMMAND),
            },
        };
        match res {
            Ok(Some(v)) => {
                let mut out = vec![0u8];
                cbor::encode_into(&v, &mut out);
                out
            }
            Ok(None) => vec![0u8],
            Err(e) => vec![e],
        }
    }

    fn get_info(&self) -> Option<Value> {
        Some(Value::Map(vec![
            (int(1), Value::Array(vec![text("FIDO_2_0")])),
            (int(3), bytes(&AAGUID)),
            (
                int(4),
                Value::Map(vec![
                    (text("rk"), Value::Bool(true)),
                    (text("up"), Value::Bool(true)),
                    (text("plat"), Value::Bool(false)),
                    (text("clientPin"), Value::Bool(self.pin_set())),
                ]),
            ),
            (int(5), int(1200)),
            (int(6), Value::Array(vec![int(1)])),
        ]))
    }

    // ---------------- PIN ----------------

    fn shared_secret(&self, peer: Option<&Value>) -> R<[u8; 32]> {
        let peer = peer.ok_or(err::MISSING_PARAMETER)?;
        let x = peer.get(-2).and_then(Value::as_bytes).ok_or(err::INVALID_PARAMETER)?;
        let y = peer.get(-3).and_then(Value::as_bytes).ok_or(err::INVALID_PARAMETER)?;
        if x.len() != 32 || y.len() != 32 {
            return Err(err::INVALID_PARAMETER);
        }
        let mut sec1 = [0u8; 65];
        sec1[0] = 4;
        sec1[1..33].copy_from_slice(x);
        sec1[33..].copy_from_slice(y);
        let pk = p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| err::INVALID_PARAMETER)?;
        let z = p256::ecdh::diffie_hellman(self.ka.to_nonzero_scalar(), pk.as_affine());
        Ok(crypto::sha256(z.raw_secret_bytes()))
    }

    fn check_pin_hash(&mut self, hash16: &[u8]) -> R<()> {
        if self.state.retries == 0 {
            return Err(err::PIN_BLOCKED);
        }
        if self.consecutive_fails >= 3 {
            return Err(err::PIN_AUTH_BLOCKED);
        }
        self.state.retries -= 1;
        self.save();
        let ok = self.state.pin_hash.is_some_and(|h| crypto::ct_eq(&h, hash16));
        if !ok {
            self.consecutive_fails += 1;
            self.ka = p256::SecretKey::random(&mut self.rng);
            return Err(if self.state.retries == 0 {
                err::PIN_BLOCKED
            } else if self.consecutive_fails >= 3 {
                err::PIN_AUTH_BLOCKED
            } else {
                err::PIN_INVALID
            });
        }
        self.state.retries = MAX_RETRIES;
        self.consecutive_fails = 0;
        self.save();
        Ok(())
    }

    fn decrypt_new_pin(&self, shared: &[u8; 32], enc: &[u8]) -> R<Vec<u8>> {
        if enc.len() != 64 {
            return Err(err::PIN_POLICY_VIOLATION);
        }
        let mut buf = enc.to_vec();
        crypto::aes_cbc_decrypt(shared, &mut buf);
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(end);
        check_pin_policy(&buf)?;
        Ok(buf)
    }

    fn client_pin(&mut self, p: &Value) -> R<Option<Value>> {
        let sub = p.get(2).and_then(Value::as_int).ok_or(err::MISSING_PARAMETER)?;
        let proto = p.get(1).and_then(Value::as_int).ok_or(err::MISSING_PARAMETER)?;
        if proto != 1 {
            return Err(err::INVALID_PARAMETER);
        }
        match sub {
            // getRetries
            1 => Ok(Some(Value::Map(vec![(int(3), int(self.state.retries as i64))]))),
            // getKeyAgreement
            2 => {
                let (x, y) = crypto::pub_xy(&self.ka.public_key());
                Ok(Some(Value::Map(vec![(int(1), cose_key(&x, &y, -25))])))
            }
            // setPIN
            3 => {
                if self.pin_set() {
                    return Err(err::NOT_ALLOWED);
                }
                let shared = self.shared_secret(p.get(3))?;
                let auth = p.get(4).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                let new_enc = p.get(5).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                let mac = crypto::hmac(&shared, &[new_enc]);
                if !crypto::ct_eq(&mac[..16], auth) {
                    return Err(err::PIN_AUTH_INVALID);
                }
                let pin = self.decrypt_new_pin(&shared, new_enc)?;
                self.set_pin_plain(&pin)?;
                Ok(None)
            }
            // changePIN
            4 => {
                if !self.pin_set() {
                    return Err(err::PIN_NOT_SET);
                }
                if self.state.retries == 0 {
                    return Err(err::PIN_BLOCKED);
                }
                let shared = self.shared_secret(p.get(3))?;
                let auth = p.get(4).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                let new_enc = p.get(5).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                let hash_enc = p.get(6).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                let mac = crypto::hmac(&shared, &[new_enc, hash_enc]);
                if !crypto::ct_eq(&mac[..16], auth) {
                    return Err(err::PIN_AUTH_INVALID);
                }
                if hash_enc.len() != 16 {
                    return Err(err::INVALID_PARAMETER);
                }
                let mut h = [0u8; 16];
                h.copy_from_slice(hash_enc);
                crypto::aes_cbc_decrypt(&shared, &mut h);
                self.check_pin_hash(&h)?;
                let pin = self.decrypt_new_pin(&shared, new_enc)?;
                self.set_pin_plain(&pin)?;
                Ok(None)
            }
            // getPinToken
            5 => {
                if !self.pin_set() {
                    return Err(err::PIN_NOT_SET);
                }
                let shared = self.shared_secret(p.get(3))?;
                let hash_enc = p.get(6).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
                if hash_enc.len() != 16 {
                    return Err(err::INVALID_PARAMETER);
                }
                let mut h = [0u8; 16];
                h.copy_from_slice(hash_enc);
                crypto::aes_cbc_decrypt(&shared, &mut h);
                self.check_pin_hash(&h)?;
                let mut tok = self.pin_token;
                crypto::aes_cbc_encrypt(&shared, &mut tok);
                Ok(Some(Value::Map(vec![(int(2), bytes(&tok))])))
            }
            _ => Err(err::INVALID_PARAMETER),
        }
    }

    /// Checks pinAuth for makeCredential/getAssertion. Returns whether UV is satisfied.
    async fn check_pin_auth(
        &mut self,
        cdh: &[u8],
        auth: Option<&Value>,
        proto: Option<&Value>,
        required: bool,
        up: &mut impl Presence,
    ) -> R<bool> {
        match auth {
            None => {
                if required && self.pin_set() {
                    Err(err::PIN_REQUIRED)
                } else {
                    Ok(false)
                }
            }
            Some(a) => {
                let a = a.as_bytes().ok_or(err::INVALID_PARAMETER)?;
                if a.is_empty() {
                    // Zero-length pinAuth: platform asks the user to pick this key.
                    up.wait_up().await?;
                    return Err(if self.pin_set() { err::PIN_INVALID } else { err::PIN_NOT_SET });
                }
                if proto.and_then(Value::as_int) != Some(1) {
                    return Err(err::PIN_AUTH_INVALID);
                }
                if !self.pin_set() {
                    return Err(err::PIN_NOT_SET);
                }
                let mac = crypto::hmac(&self.pin_token, &[cdh]);
                if !crypto::ct_eq(&mac[..16], a) {
                    return Err(err::PIN_AUTH_INVALID);
                }
                Ok(true)
            }
        }
    }

    // ---------------- credentials ----------------

    fn auth_data(&mut self, rp_id_hash: &[u8; 32], flags: u8) -> Vec<u8> {
        self.state.counter = self.state.counter.wrapping_add(1);
        self.save();
        let mut ad = Vec::with_capacity(37);
        ad.extend_from_slice(rp_id_hash);
        ad.push(flags);
        ad.extend_from_slice(&self.state.counter.to_be_bytes());
        ad
    }

    async fn make_credential(&mut self, p: &Value, up: &mut impl Presence) -> R<Option<Value>> {
        let cdh = p.get(1).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?.to_vec();
        let rp = p.get(2).ok_or(err::MISSING_PARAMETER)?;
        let user = p.get(3).ok_or(err::MISSING_PARAMETER)?;
        let algs = p.get(4).and_then(Value::as_array).ok_or(err::MISSING_PARAMETER)?;
        let rp_id = rp.get_text("id").and_then(Value::as_text).ok_or(err::MISSING_PARAMETER)?;
        let user_id = user.get_text("id").and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?;
        if user_id.len() > 64 {
            return Err(err::INVALID_LENGTH);
        }
        if !algs.iter().any(|a| {
            a.get_text("alg").and_then(Value::as_int) == Some(-7)
                && a.get_text("type").and_then(Value::as_text) == Some("public-key")
        }) {
            return Err(err::UNSUPPORTED_ALGORITHM);
        }
        let mut rk = false;
        if let Some(o) = p.get(7) {
            if o.get_text("uv").and_then(Value::as_bool) == Some(true) {
                return Err(err::UNSUPPORTED_OPTION);
            }
            if o.get_text("up").and_then(Value::as_bool) == Some(false) {
                return Err(err::INVALID_OPTION);
            }
            rk = o.get_text("rk").and_then(Value::as_bool).unwrap_or(false);
        }
        let uv = self.check_pin_auth(&cdh, p.get(8), p.get(9), true, up).await?;
        let rp_id_hash = crypto::sha256(rp_id.as_bytes());

        if let Some(ex) = p.get(5).and_then(Value::as_array) {
            for c in ex {
                if let Some(id) = c.get_text("id").and_then(Value::as_bytes) {
                    if crypto::check_cred_id(&self.state.master, &rp_id_hash, id).is_some() {
                        let _ = up.wait_up().await;
                        return Err(err::CREDENTIAL_EXCLUDED);
                    }
                }
            }
        }
        if rk
            && self.rks.len() >= MAX_RK
            && !self.rks.iter().any(|r| r.rp_id_hash == rp_id_hash && r.user_id == user_id)
        {
            return Err(err::KEY_STORE_FULL);
        }

        up.wait_up().await?;

        let nonce: [u8; 16] = self.rng.array();
        let cred_id = crypto::make_cred_id(&self.state.master, &rp_id_hash, &nonce);
        let sk = crypto::cred_key(&self.state.master, &rp_id_hash, &nonce);
        if rk {
            self.rks.retain(|r| !(r.rp_id_hash == rp_id_hash && r.user_id == user_id));
            self.rks.push(Rk {
                rp_id_hash,
                cred_id,
                user_id: user_id.to_vec(),
                user_name: store::clip(user.get_text("name").and_then(Value::as_text).unwrap_or("")),
                display_name: store::clip(
                    user.get_text("displayName").and_then(Value::as_text).unwrap_or(""),
                ),
            });
            self.store.save_rks(&self.rks);
        }

        let flags = 0x01 | if uv { 0x04 } else { 0 } | 0x40;
        let mut ad = self.auth_data(&rp_id_hash, flags);
        ad.extend_from_slice(&AAGUID);
        ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        ad.extend_from_slice(&cred_id);
        let (x, y) = crypto::pub_xy(&sk.verifying_key().into());
        cbor::encode_into(&cose_key(&x, &y, -7), &mut ad);

        let mut msg = ad.clone();
        msg.extend_from_slice(&cdh);
        let sig: Signature = sk.sign(&msg);
        Ok(Some(Value::Map(vec![
            (int(1), text("packed")),
            (int(2), Value::Bytes(ad)),
            (
                int(3),
                Value::Map(vec![(text("alg"), int(-7)), (text("sig"), bytes(sig.to_der().as_bytes()))]),
            ),
        ])))
    }

    async fn get_assertion(&mut self, p: &Value, up: &mut impl Presence) -> R<Option<Value>> {
        let rp_id = p.get(1).and_then(Value::as_text).ok_or(err::MISSING_PARAMETER)?;
        let cdh = p.get(2).and_then(Value::as_bytes).ok_or(err::MISSING_PARAMETER)?.to_vec();
        let mut want_up = true;
        if let Some(o) = p.get(5) {
            if o.get_text("uv").and_then(Value::as_bool) == Some(true) {
                return Err(err::UNSUPPORTED_OPTION);
            }
            want_up = o.get_text("up").and_then(Value::as_bool).unwrap_or(true);
        }
        let uv = self.check_pin_auth(&cdh, p.get(6), p.get(7), false, up).await?;
        let rp_id_hash = crypto::sha256(rp_id.as_bytes());

        // Allow-list flow: first credential we issued for this RP.
        let mut allowed: Option<[u8; 32]> = None;
        let mut rk_indices: Vec<usize> = Vec::new();
        match p.get(3).and_then(Value::as_array) {
            Some(list) if !list.is_empty() => {
                for c in list {
                    if let Some(id) = c.get_text("id").and_then(Value::as_bytes) {
                        if crypto::check_cred_id(&self.state.master, &rp_id_hash, id).is_some() {
                            allowed = Some(id.try_into().unwrap());
                            break;
                        }
                    }
                }
                if allowed.is_none() {
                    return Err(err::NO_CREDENTIALS);
                }
            }
            _ => {
                rk_indices = (0..self.rks.len()).rev().filter(|&i| self.rks[i].rp_id_hash == rp_id_hash).collect();
                if rk_indices.is_empty() {
                    return Err(err::NO_CREDENTIALS);
                }
            }
        }

        if want_up {
            up.wait_up().await?;
        }
        let flags = if want_up { 0x01 } else { 0 } | if uv { 0x04 } else { 0 };

        if let Some(id) = allowed {
            return Ok(Some(self.assertion(&rp_id_hash, &id, &cdh, flags, None, uv, None)));
        }
        let total = rk_indices.len();
        let first = rk_indices[0];
        let rk = self.rks[first].clone();
        let resp = self.assertion(&rp_id_hash, &rk.cred_id, &cdh, flags, Some(&rk), uv, (total > 1).then_some(total));
        if total > 1 {
            self.next = Some(NextAssertion { rk_indices, idx: 1, rp_id_hash, cdh, flags, at: Instant::now() });
        }
        Ok(Some(resp))
    }

    fn get_next_assertion(&mut self) -> R<Option<Value>> {
        let mut n = self.next.take().ok_or(err::NOT_ALLOWED)?;
        if n.idx >= n.rk_indices.len() || n.at.elapsed() > NEXT_ASSERTION_TTL {
            return Err(err::NOT_ALLOWED);
        }
        let rk = self.rks.get(n.rk_indices[n.idx]).cloned().ok_or(err::NOT_ALLOWED)?;
        let uv = n.flags & 0x04 != 0;
        let resp = self.assertion(&n.rp_id_hash, &rk.cred_id, &n.cdh.clone(), n.flags, Some(&rk), uv, None);
        n.idx += 1;
        n.at = Instant::now();
        self.next = Some(n);
        Ok(Some(resp))
    }

    #[allow(clippy::too_many_arguments)]
    fn assertion(
        &mut self,
        rp_id_hash: &[u8; 32],
        cred_id: &[u8; 32],
        cdh: &[u8],
        flags: u8,
        rk: Option<&Rk>,
        uv: bool,
        count: Option<usize>,
    ) -> Value {
        let nonce: [u8; 16] = cred_id[..16].try_into().unwrap();
        let sk = crypto::cred_key(&self.state.master, rp_id_hash, &nonce);
        let ad = self.auth_data(rp_id_hash, flags);
        let mut msg = ad.clone();
        msg.extend_from_slice(cdh);
        let sig: Signature = sk.sign(&msg);
        let mut m = vec![
            (
                int(1),
                Value::Map(vec![(text("id"), bytes(cred_id)), (text("type"), text("public-key"))]),
            ),
            (int(2), Value::Bytes(ad)),
            (int(3), bytes(sig.to_der().as_bytes())),
        ];
        if let Some(rk) = rk {
            let mut u = vec![(text("id"), bytes(&rk.user_id))];
            if uv {
                if !rk.user_name.is_empty() {
                    u.push((text("name"), text(&rk.user_name)));
                }
                if !rk.display_name.is_empty() {
                    u.push((text("displayName"), text(&rk.display_name)));
                }
            }
            m.push((int(4), Value::Map(u)));
        }
        if let Some(c) = count {
            m.push((int(5), int(c as i64)));
        }
        Value::Map(m)
    }

    async fn reset(&mut self, up: &mut impl Presence) -> R<Option<Value>> {
        if self.boot.elapsed() > RESET_WINDOW {
            return Err(err::NOT_ALLOWED);
        }
        up.wait_up().await?;
        self.wipe();
        Ok(None)
    }
}

pub fn check_pin_policy(pin: &[u8]) -> R<()> {
    let s = core::str::from_utf8(pin).map_err(|_| err::PIN_POLICY_VIOLATION)?;
    if s.chars().count() < MIN_PIN_LEN || pin.len() > 63 {
        return Err(err::PIN_POLICY_VIOLATION);
    }
    Ok(())
}

fn cose_key(x: &[u8; 32], y: &[u8; 32], alg: i64) -> Value {
    Value::Map(vec![(int(1), int(2)), (int(3), int(alg)), (int(-1), int(1)), (int(-2), bytes(x)), (int(-3), bytes(y))])
}
