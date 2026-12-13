//! ESP32-S3 FIDO2 security key firmware.
//!
//! - Native USB (GPIO19/20): FIDO HID authenticator (CTAP 2.0, PIN protocol 1).
//! - UART0 (USB-UART bridge, 115200): configuration console.
//! - BOOT button (GPIO0): short press = approve (user presence), hold 10 s = factory reset.
#![no_std]
#![no_main]

extern crate alloc;

mod cbor;
mod console;
#[allow(deprecated)]
mod crypto;
mod ctap;
mod hid;
mod store;

use embassy_futures::join::join4;
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, mutex::Mutex};
use embassy_usb::class::hid::{Config as HidConfig, HidReaderWriter, State as HidState};
use esp_backtrace as _;
use esp_hal::{
    clock::CpuClock,
    gpio::{Input, InputConfig, Pull},
    rng::{Rng, TrngSource},
    timer::timg::TimerGroup,
    uart::{Config as UartConfig, Uart},
    usb::otg::{embassy_usb_device::Driver, Usb},
};

esp_bootloader_esp_idf::esp_app_desc!();

const FIDO_REPORT_DESCRIPTOR: &[u8] = &[
    0x06, 0xD0, 0xF1, // Usage Page (FIDO Alliance)
    0x09, 0x01, // Usage (CTAPHID)
    0xA1, 0x01, // Collection (Application)
    0x09, 0x20, //   Usage (Input Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x81, 0x02, //   Input (Data, Var, Abs)
    0x09, 0x21, //   Usage (Output Report Data)
    0x15, 0x00, //   Logical Minimum (0)
    0x26, 0xFF, 0x00, //   Logical Maximum (255)
    0x75, 0x08, //   Report Size (8)
    0x95, 0x40, //   Report Count (64)
    0x91, 0x02, //   Output (Data, Var, Abs)
    0xC0, // End Collection
];

#[esp_rtos::main]
async fn main(_spawner: embassy_executor::Spawner) -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    esp_alloc::heap_allocator!(size: 96 * 1024);

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0, peripherals.FROM_CPU_INTR0);

    let _trng = TrngSource::new(peripherals.RNG, peripherals.ADC1);
    let rng = crypto::HwRng(Rng::new());

    let button = Input::new(peripherals.GPIO0, InputConfig::default().with_pull(Pull::Up));

    let uart = Uart::new(peripherals.UART0, UartConfig::default().with_baudrate(115_200))
        .expect("uart")
        .with_rx(peripherals.GPIO44)
        .with_tx(peripherals.GPIO43)
        .into_async();

    let store = store::Store::new(esp_storage::FlashStorage::new(peripherals.FLASH));
    let auth = Mutex::<NoopRawMutex, _>::new(ctap::Authenticator::new(store, rng));

    // ---- USB ----
    let usb = Usb::new_fs(peripherals.USB_FS, peripherals.GPIO20, peripherals.GPIO19);
    let mut ep_out_buffer = [0u8; 1024];
    let driver = Driver::new(usb, &mut ep_out_buffer, Default::default());

    let mut config = embassy_usb::Config::new(0x303A, 0x82F1);
    config.manufacturer = Some("esp32s3-fido2-key");
    config.product = Some("ESP32-S3 FIDO2 Key");
    config.serial_number = Some("F1D0C0DE");
    config.max_power = 100;
    config.max_packet_size_0 = 64;

    let mut config_descriptor = [0u8; 256];
    let mut bos_descriptor = [0u8; 256];
    let mut msos_descriptor = [0u8; 0];
    let mut control_buf = [0u8; 64];
    let mut hid_state = HidState::new();
    let mut builder = embassy_usb::Builder::new(
        driver,
        config,
        &mut config_descriptor,
        &mut bos_descriptor,
        &mut msos_descriptor,
        &mut control_buf,
    );
    let hid = HidReaderWriter::<_, 64, 64>::new(
        &mut builder,
        &mut hid_state,
        HidConfig { report_descriptor: FIDO_REPORT_DESCRIPTOR, request_handler: None, poll_ms: 5, max_packet_size: 64 },
    );
    let mut usb = builder.build();
    let (reader, writer) = hid.split();

    esp_println::println!("ESP32-S3 FIDO2 key firmware {} started", env!("CARGO_PKG_VERSION"));

    join4(
        usb.run(),
        hid::run(reader, writer, &auth, &button),
        console::run(uart, &auth, &button),
        console::button_monitor(&auth, &button),
    )
    .await;
    unreachable!()
}
