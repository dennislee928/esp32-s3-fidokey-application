//! Persistent state in the flash region normally used for NVS (0x9000..0xF000).
//! 0x9000: device state (master secret, PIN hash, retries, counter).
//! 0xA000..0xD000: resident (discoverable) credentials.

use alloc::{string::String, vec::Vec};
use embedded_storage::{ReadStorage, Storage};
use esp_storage::FlashStorage;

const STATE_ADDR: u32 = 0x9000;
const RK_ADDR: u32 = 0xA000;
const RK_REGION: usize = 0x3000;
pub const MAX_RK: usize = 40;
const FIELD: usize = 64;
const RK_SIZE: usize = 32 + 32 + 3 * (1 + FIELD); // 259

pub const MAX_RETRIES: u8 = 8;

#[derive(Clone)]
pub struct State {
    pub master: [u8; 32],
    pub pin_hash: Option<[u8; 16]>,
    pub retries: u8,
    pub counter: u32,
}

#[derive(Clone)]
pub struct Rk {
    pub rp_id_hash: [u8; 32],
    pub cred_id: [u8; 32],
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Truncate to at most FIELD bytes on a UTF-8 boundary.
pub fn clip(s: &str) -> String {
    let mut end = s.len().min(FIELD);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&s[..end])
}

pub struct Store {
    flash: FlashStorage<'static>,
}

impl Store {
    pub fn new(flash: FlashStorage<'static>) -> Self {
        Self { flash }
    }

    pub fn load_state(&mut self) -> Option<State> {
        let mut b = [0u8; 64];
        self.flash.read(STATE_ADDR, &mut b).ok()?;
        if &b[0..4] != b"FK01" {
            return None;
        }
        let crc = u32::from_le_bytes(b[58..62].try_into().unwrap());
        if crc != crc32(&b[..58]) {
            return None;
        }
        let mut master = [0u8; 32];
        master.copy_from_slice(&b[4..36]);
        let pin_hash = (b[36] == 1).then(|| b[37..53].try_into().unwrap());
        Some(State {
            master,
            pin_hash,
            retries: b[53].min(MAX_RETRIES),
            counter: u32::from_le_bytes(b[54..58].try_into().unwrap()),
        })
    }

    pub fn save_state(&mut self, s: &State) {
        let mut b = [0xffu8; 64];
        b[0..4].copy_from_slice(b"FK01");
        b[4..36].copy_from_slice(&s.master);
        match s.pin_hash {
            Some(h) => {
                b[36] = 1;
                b[37..53].copy_from_slice(&h);
            }
            None => {
                b[36] = 0;
                b[37..53].fill(0);
            }
        }
        b[53] = s.retries;
        b[54..58].copy_from_slice(&s.counter.to_le_bytes());
        let crc = crc32(&b[..58]);
        b[58..62].copy_from_slice(&crc.to_le_bytes());
        if self.flash.write(STATE_ADDR, &b).is_err() {
            esp_println::println!("flash: state write failed");
        }
    }

    pub fn load_rks(&mut self) -> Vec<Rk> {
        let mut out = Vec::new();
        let mut hdr = [0u8; 6];
        if self.flash.read(RK_ADDR, &mut hdr).is_err() || &hdr[0..4] != b"FKR1" {
            return out;
        }
        let n = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
        if n > MAX_RK {
            return out;
        }
        let len = 6 + n * RK_SIZE;
        let mut buf = alloc::vec![0u8; len + 4];
        if self.flash.read(RK_ADDR, &mut buf).is_err() {
            return out;
        }
        let crc = u32::from_le_bytes(buf[len..len + 4].try_into().unwrap());
        if crc != crc32(&buf[..len]) {
            return out;
        }
        for i in 0..n {
            let r = &buf[6 + i * RK_SIZE..6 + (i + 1) * RK_SIZE];
            let field = |off: usize| -> &[u8] {
                let l = (r[off] as usize).min(FIELD);
                &r[off + 1..off + 1 + l]
            };
            out.push(Rk {
                rp_id_hash: r[0..32].try_into().unwrap(),
                cred_id: r[32..64].try_into().unwrap(),
                user_id: field(64).to_vec(),
                user_name: String::from_utf8_lossy(field(64 + 65)).into_owned(),
                display_name: String::from_utf8_lossy(field(64 + 130)).into_owned(),
            });
        }
        out
    }

    pub fn save_rks(&mut self, rks: &[Rk]) {
        let n = rks.len().min(MAX_RK);
        let len = 6 + n * RK_SIZE;
        let mut buf = alloc::vec![0u8; len + 4];
        buf[0..4].copy_from_slice(b"FKR1");
        buf[4..6].copy_from_slice(&(n as u16).to_le_bytes());
        for (i, rk) in rks.iter().take(n).enumerate() {
            let r = &mut buf[6 + i * RK_SIZE..6 + (i + 1) * RK_SIZE];
            r[0..32].copy_from_slice(&rk.rp_id_hash);
            r[32..64].copy_from_slice(&rk.cred_id);
            let mut put = |off: usize, v: &[u8]| {
                let l = v.len().min(FIELD);
                r[off] = l as u8;
                r[off + 1..off + 1 + l].copy_from_slice(&v[..l]);
            };
            put(64, &rk.user_id);
            put(64 + 65, rk.user_name.as_bytes());
            put(64 + 130, rk.display_name.as_bytes());
        }
        let crc = crc32(&buf[..len]);
        buf[len..len + 4].copy_from_slice(&crc.to_le_bytes());
        debug_assert!(buf.len() <= RK_REGION);
        if self.flash.write(RK_ADDR, &buf).is_err() {
            esp_println::println!("flash: credential write failed");
        }
    }
}
