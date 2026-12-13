//! CTAPHID transport over a 64-byte HID interface.

use alloc::vec::Vec;
use embassy_futures::select::{select, Either};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex};
use embassy_time::{Duration, Instant, Timer};
use embassy_usb::class::hid::{HidReader, HidWriter};
use esp_hal::{gpio::Input, usb::otg::embassy_usb_device::Driver};

use crate::ctap::{err, Authenticator, Presence};

pub type Reader<'d> = HidReader<'d, Driver<'d>, 64>;
pub type Writer<'d> = HidWriter<'d, Driver<'d>, 64>;

const CMD_PING: u8 = 0x81;
const CMD_MSG: u8 = 0x83;
const CMD_INIT: u8 = 0x86;
const CMD_WINK: u8 = 0x88;
const CMD_CBOR: u8 = 0x90;
const CMD_CANCEL: u8 = 0x91;
const CMD_KEEPALIVE: u8 = 0xBB;
const CMD_ERROR: u8 = 0xBF;

const ERR_INVALID_CMD: u8 = 0x01;
const ERR_INVALID_LEN: u8 = 0x03;
const ERR_INVALID_SEQ: u8 = 0x04;
const ERR_CHANNEL_BUSY: u8 = 0x06;
const ERR_INVALID_CHANNEL: u8 = 0x0B;

const BROADCAST: u32 = 0xFFFF_FFFF;
const MAX_MSG: usize = 7609;
const UP_TIMEOUT: Duration = Duration::from_secs(30);
const SHORT_PRESS_MIN: Duration = Duration::from_millis(30);
const SHORT_PRESS_MAX: Duration = Duration::from_millis(2000);

async fn send(w: &mut Writer<'_>, cid: u32, cmd: u8, data: &[u8]) {
    let mut p = [0u8; 64];
    p[0..4].copy_from_slice(&cid.to_be_bytes());
    p[4] = cmd;
    p[5..7].copy_from_slice(&(data.len() as u16).to_be_bytes());
    let n = data.len().min(57);
    p[7..7 + n].copy_from_slice(&data[..n]);
    let _ = w.write(&p).await;
    let mut rest = &data[n..];
    let mut seq = 0u8;
    while !rest.is_empty() {
        let mut p = [0u8; 64];
        p[0..4].copy_from_slice(&cid.to_be_bytes());
        p[4] = seq;
        let n = rest.len().min(59);
        p[5..5 + n].copy_from_slice(&rest[..n]);
        let _ = w.write(&p).await;
        rest = &rest[n..];
        seq += 1;
    }
}

async fn send_error(w: &mut Writer<'_>, cid: u32, code: u8) {
    send(w, cid, CMD_ERROR, &[code]).await;
}

/// User presence via the BOOT button (GPIO0, active low) with CTAPHID keepalives.
struct Up<'a, 'r, 'd, 'b> {
    reader: &'r mut Reader<'d>,
    writer: &'r mut Writer<'d>,
    cid: u32,
    button: &'a Input<'b>,
}

impl Presence for Up<'_, '_, '_, '_> {
    /// Approve = a short press (released within 2 s). Longer holds are ignored here,
    /// because holding the button for 10 s is the factory-reset gesture.
    async fn wait_up(&mut self) -> Result<(), u8> {
        esp_println::println!("[fido] short-press the button to approve");
        let deadline = Instant::now() + UP_TIMEOUT;
        let mut buf = [0u8; 64];
        // Require a fresh press if the button is already down.
        let mut armed = !self.button.is_low();
        let mut pressed_at: Option<Instant> = None;
        let mut last_keepalive = Instant::now() - Duration::from_secs(1);
        loop {
            let low = self.button.is_low();
            match (armed, low, pressed_at) {
                (false, false, _) => armed = true,
                (true, true, None) => pressed_at = Some(Instant::now()),
                (true, false, Some(t)) => {
                    let held = t.elapsed();
                    pressed_at = None;
                    if held >= SHORT_PRESS_MIN && held <= SHORT_PRESS_MAX {
                        return Ok(());
                    }
                }
                _ => {}
            }
            if Instant::now() > deadline {
                return Err(err::USER_ACTION_TIMEOUT);
            }
            if last_keepalive.elapsed() >= Duration::from_millis(100) {
                send(self.writer, self.cid, CMD_KEEPALIVE, &[2]).await;
                last_keepalive = Instant::now();
            }
            if let Either::First(Ok(_)) = select(self.reader.read(&mut buf), Timer::after_millis(15)).await {
                let cid = u32::from_be_bytes(buf[0..4].try_into().unwrap());
                if cid == self.cid && buf[4] == CMD_CANCEL {
                    return Err(err::KEEPALIVE_CANCEL);
                }
            }
        }
    }
}

struct Pending {
    cid: u32,
    cmd: u8,
    need: usize,
    seq: u8,
    data: Vec<u8>,
    started: Instant,
}

pub async fn run<'d>(
    mut reader: Reader<'d>,
    mut writer: Writer<'d>,
    auth: &Mutex<NoopRawMutex, Authenticator>,
    button: &Input<'_>,
) -> ! {
    let mut next_cid: u32 = 1;
    let mut pending: Option<Pending> = None;
    let mut buf = [0u8; 64];
    loop {
        reader.ready().await;
        if reader.read(&mut buf).await.is_err() {
            pending = None;
            continue;
        }
        let cid = u32::from_be_bytes(buf[0..4].try_into().unwrap());
        if cid == 0 {
            send_error(&mut writer, cid, ERR_INVALID_CHANNEL).await;
            continue;
        }
        // Drop stale partial messages (transaction timeout ~3 s).
        if pending.as_ref().is_some_and(|p| p.started.elapsed() > Duration::from_secs(3)) {
            pending = None;
        }

        if buf[4] & 0x80 != 0 {
            // Initialization packet.
            let cmd = buf[4];
            if let Some(p) = &pending {
                if p.cid != cid {
                    if cmd != CMD_INIT {
                        send_error(&mut writer, cid, ERR_CHANNEL_BUSY).await;
                        continue;
                    }
                } else if cmd != CMD_INIT {
                    send_error(&mut writer, cid, ERR_INVALID_SEQ).await;
                    pending = None;
                    continue;
                }
            }
            let need = u16::from_be_bytes([buf[5], buf[6]]) as usize;
            if need > MAX_MSG {
                send_error(&mut writer, cid, ERR_INVALID_LEN).await;
                continue;
            }
            let mut data = Vec::with_capacity(need);
            data.extend_from_slice(&buf[7..7 + need.min(57)]);
            pending = Some(Pending { cid, cmd, need, seq: 0, data, started: Instant::now() });
        } else {
            let Some(p) = pending.as_mut() else { continue };
            if p.cid != cid {
                send_error(&mut writer, cid, ERR_CHANNEL_BUSY).await;
                continue;
            }
            if buf[4] != p.seq {
                send_error(&mut writer, cid, ERR_INVALID_SEQ).await;
                pending = None;
                continue;
            }
            p.seq += 1;
            let n = (p.need - p.data.len()).min(59);
            p.data.extend_from_slice(&buf[5..5 + n]);
        }

        let complete = pending.as_ref().is_some_and(|p| p.data.len() >= p.need);
        if !complete {
            continue;
        }
        let Pending { cid, cmd, data, .. } = pending.take().unwrap();

        match cmd {
            CMD_INIT => {
                if data.len() != 8 {
                    send_error(&mut writer, cid, ERR_INVALID_LEN).await;
                    continue;
                }
                let new_cid = if cid == BROADCAST {
                    let c = next_cid;
                    next_cid = next_cid.wrapping_add(1).max(1);
                    if next_cid == BROADCAST {
                        next_cid = 1;
                    }
                    c
                } else {
                    cid
                };
                let mut r = [0u8; 17];
                r[..8].copy_from_slice(&data);
                r[8..12].copy_from_slice(&new_cid.to_be_bytes());
                r[12] = 2; // CTAPHID protocol version
                r[13] = 1; // device major
                r[14] = 0; // minor
                r[15] = 0; // build
                r[16] = 0x01 | 0x04 | 0x08; // WINK | CBOR | NMSG
                send(&mut writer, cid, CMD_INIT, &r).await;
            }
            _ if cid == BROADCAST => send_error(&mut writer, cid, ERR_INVALID_CHANNEL).await,
            CMD_PING => send(&mut writer, cid, CMD_PING, &data).await,
            CMD_WINK => send(&mut writer, cid, CMD_WINK, &[]).await,
            CMD_CANCEL => {}
            CMD_CBOR => {
                let resp = {
                    let mut a = auth.lock().await;
                    let mut up = Up { reader: &mut reader, writer: &mut writer, cid, button };
                    a.handle(&data, &mut up).await
                };
                send(&mut writer, cid, CMD_CBOR, &resp).await;
            }
            CMD_MSG => send_error(&mut writer, cid, ERR_INVALID_CMD).await,
            _ => send_error(&mut writer, cid, ERR_INVALID_CMD).await,
        }
    }
}
