//! Configuration console on UART0 (the board's USB-UART "config" port), 115200 8N1.
//!
//! Commands: help, status, setpin <pin>, changepin <old> <new>, factory-reset, reboot

use alloc::{format, string::String};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex};
use embassy_time::{Duration, Instant, Timer};
use esp_hal::{gpio::Input, uart::Uart, Async};

use crate::ctap::{err, Authenticator, MIN_PIN_LEN};
use crate::store::MAX_RK;

const HELP: &str = "\r\nESP32-S3 FIDO2 key - config console\r\n\
  status                  show PIN state and stored passkeys\r\n\
  setpin <pin>            set the PIN (only when no PIN is set)\r\n\
  changepin <old> <new>   change the PIN\r\n\
  factory-reset           erase PIN and ALL credentials (then short-press the button)\r\n\
  reboot                  restart the key\r\n\
\r\n\
Button (BOOT): short press = approve a FIDO request; hold 10 s = factory reset.\r\n";

async fn out(uart: &mut Uart<'_, Async>, s: &str) {
    let mut b = s.as_bytes();
    while !b.is_empty() {
        match uart.write_async(b).await {
            Ok(n) => b = &b[n..],
            Err(_) => return,
        }
    }
    let _ = uart.flush_async().await;
}

fn pin_error(code: u8) -> &'static str {
    match code {
        err::PIN_INVALID => "wrong PIN",
        err::PIN_BLOCKED => "PIN blocked: use factory-reset",
        err::PIN_AUTH_BLOCKED => "too many wrong PINs: unplug and replug the key",
        err::PIN_POLICY_VIOLATION => "PIN must be 4-63 characters",
        _ => "failed",
    }
}

async fn wait_button(button: &Input<'_>, secs: u64) -> bool {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if button.is_low() {
            return true;
        }
        Timer::after_millis(20).await;
    }
    false
}

async fn exec(line: &str, uart: &mut Uart<'_, Async>, auth: &Mutex<NoopRawMutex, Authenticator>, button: &Input<'_>) {
    let mut it = line.split_whitespace();
    let Some(cmd) = it.next() else { return };
    match cmd {
        "help" | "?" => out(uart, HELP).await,
        "status" => {
            let a = auth.lock().await;
            let msg = format!(
                "firmware {}\r\nPIN set: {}\r\nPIN retries left: {}\r\npasskeys stored: {}/{}\r\nsignature counter: {}\r\n",
                env!("CARGO_PKG_VERSION"),
                if a.pin_set() { "yes" } else { "no" },
                a.state.retries,
                a.rks.len(),
                MAX_RK,
                a.state.counter
            );
            drop(a);
            out(uart, &msg).await;
        }
        "setpin" => {
            let Some(pin) = it.next() else {
                return out(uart, "usage: setpin <pin>\r\n").await;
            };
            let mut a = auth.lock().await;
            let msg = if a.pin_set() {
                "a PIN is already set: use changepin, or factory-reset\r\n"
            } else {
                match a.set_pin_plain(pin.as_bytes()) {
                    Ok(()) => "PIN set\r\n",
                    Err(_) => "PIN must be 4-63 characters\r\n",
                }
            };
            drop(a);
            out(uart, msg).await;
        }
        "changepin" => {
            let (Some(old), Some(new)) = (it.next(), it.next()) else {
                return out(uart, "usage: changepin <old> <new>\r\n").await;
            };
            let mut a = auth.lock().await;
            let msg: String = if !a.pin_set() {
                String::from("no PIN set: use setpin\r\n")
            } else if new.chars().count() < MIN_PIN_LEN || new.len() > 63 {
                String::from("new PIN must be 4-63 characters\r\n")
            } else {
                match a.verify_pin_plain(old.as_bytes()) {
                    Ok(()) => match a.set_pin_plain(new.as_bytes()) {
                        Ok(()) => String::from("PIN changed\r\n"),
                        Err(e) => format!("{}\r\n", pin_error(e)),
                    },
                    Err(e) => format!("{} ({} tries left)\r\n", pin_error(e), a.state.retries),
                }
            };
            drop(a);
            out(uart, &msg).await;
        }
        "factory-reset" => {
            out(uart, "This erases the PIN and ALL passkeys. Short-press the button within 10 s to confirm...\r\n").await;
            if wait_button(button, 10).await {
                auth.lock().await.wipe();
                out(uart, "Key erased. No PIN is set; use setpin <pin>.\r\n").await;
            } else {
                out(uart, "Cancelled.\r\n").await;
            }
        }
        "reboot" => {
            out(uart, "rebooting\r\n").await;
            Timer::after_millis(50).await;
            esp_hal::system::software_reset();
        }
        _ => out(uart, "unknown command; type help\r\n").await,
    }
}

pub async fn run(mut uart: Uart<'_, Async>, auth: &Mutex<NoopRawMutex, Authenticator>, button: &Input<'_>) -> ! {
    out(&mut uart, "\r\nESP32-S3 FIDO2 key ready. Type 'help'.\r\n> ").await;
    let mut line = String::new();
    let mut buf = [0u8; 32];
    loop {
        let n = match uart.read_async(&mut buf).await {
            Ok(n) => n,
            Err(_) => continue,
        };
        for &c in &buf[..n] {
            match c {
                b'\r' | b'\n' => {
                    out(&mut uart, "\r\n").await;
                    let l = core::mem::take(&mut line);
                    exec(l.trim(), &mut uart, auth, button).await;
                    out(&mut uart, "> ").await;
                }
                0x08 | 0x7f => {
                    if line.pop().is_some() {
                        out(&mut uart, "\x08 \x08").await;
                    }
                }
                0x20..=0x7e if line.len() < 160 => {
                    line.push(c as char);
                    // Echo, but never echo PIN digits in clear after a PIN command.
                    let hide = line.starts_with("setpin ") || line.starts_with("changepin ");
                    let echo = [if hide && c != b' ' { b'*' } else { c }];
                    out(&mut uart, core::str::from_utf8(&echo).unwrap_or("*")).await;
                }
                _ => {}
            }
        }
    }
}

/// Watches the button: holding it for 10 s (while powered) factory-resets the key.
pub async fn button_monitor(auth: &Mutex<NoopRawMutex, Authenticator>, button: &Input<'_>) -> ! {
    const HOLD: Duration = Duration::from_secs(10);
    loop {
        while !button.is_low() {
            Timer::after_millis(20).await;
        }
        let start = Instant::now();
        let mut announced = false;
        while button.is_low() {
            if !announced && start.elapsed() >= Duration::from_secs(3) {
                esp_println::println!("[button] keep holding for a factory reset...");
                announced = true;
            }
            if start.elapsed() >= HOLD {
                auth.lock().await.wipe();
                esp_println::println!("[button] FACTORY RESET done: PIN and all credentials erased");
                while button.is_low() {
                    Timer::after_millis(20).await;
                }
                break;
            }
            Timer::after_millis(20).await;
        }
    }
}
