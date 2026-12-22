// SPDX-License-Identifier: Apache-2.0
//! USB indicator for the wired Raspberry Pi Pico 2, not the Pico 2 W.
#![no_std]
#![no_main]

use embedded_hal::digital::{OutputPin, PinState};
use fugit::MicrosDurationU32;
use pico_indicator::{ACK, Action, Decoder, Display};
use rp235x_hal as hal;
use usb_device::{class_prelude::UsbBusAllocator, prelude::*};
use usbd_serial::{CdcAcmClass, USB_CLASS_CDC, UsbError};

// The RP2350 boot ROM expects the image definition in the first 4 KiB.
#[unsafe(link_section = ".start_block")]
#[used]
static IMAGE_DEF: hal::block::ImageDef = hal::block::ImageDef::secure_exe();

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

#[hal::entry]
fn main() -> ! {
    let mut p = hal::pac::Peripherals::take().unwrap();
    let mut watchdog = hal::Watchdog::new(p.WATCHDOG);
    let clocks = hal::clocks::init_clocks_and_plls(
        12_000_000,
        p.XOSC,
        p.CLOCKS,
        p.PLL_SYS,
        p.PLL_USB,
        &mut p.RESETS,
        &mut watchdog,
    )
    .unwrap();
    let sio = hal::Sio::new(p.SIO);
    let pins = hal::gpio::Pins::new(p.IO_BANK0, p.PADS_BANK0, sio.gpio_bank0, &mut p.RESETS);
    let mut led = pins.gpio25.into_push_pull_output_in_state(PinState::Low);
    let timer = hal::Timer::new_timer0(p.TIMER0, &mut p.RESETS, &clocks);
    let bus = UsbBusAllocator::new(hal::usb::UsbBus::new(
        p.USB,
        p.USB_DPRAM,
        clocks.usb_clock,
        true,
        &mut p.RESETS,
    ));
    let mut serial = CdcAcmClass::new(&bus, 64);
    // Prototype IDs from the rp-hal USB example. No production VID allocation.
    let mut usb = UsbDeviceBuilder::new(&bus, UsbVidPid(0x16c0, 0x27dd))
        .strings(&[StringDescriptors::default().product("Chinwag Pico 2 Indicator")])
        .unwrap()
        .max_packet_size_0(64)
        .unwrap()
        .device_class(USB_CLASS_CDC)
        .build();

    let mut decoder = Decoder::default();
    let mut packet = [0u8; 64];
    let mut pending = 0..0;
    let mut display = Display::default();
    let mut dtr = false;
    watchdog.start(MicrosDurationU32::micros(2_000_000));
    loop {
        watchdog.feed();
        usb.poll(&mut [&mut serial]);
        let now = timer.get_counter().ticks();
        if usb.state() != UsbDeviceState::Configured || serial.dtr() != dtr {
            // A new connection never inherits a partial frame or queued response.
            led.set_low().unwrap();
            display = Display::default();
            dtr = serial.dtr();
            pending = 0..0;
            decoder = Decoder::default();
            continue;
        }
        match display.advance(now) {
            Action::Read => {}
            Action::Wait => continue,
            Action::Off => {
                led.set_low().unwrap();
                continue;
            }
            Action::Reply => {
                // Retry endpoint backpressure only. Never replay a sent packet.
                if !matches!(serial.write_packet(ACK), Err(UsbError::WouldBlock)) {
                    display = Display::default();
                }
                continue;
            }
        }
        if pending.is_empty() {
            match serial.read_packet(&mut packet) {
                Ok(n) => pending = 0..n,
                Err(UsbError::WouldBlock) => continue,
                Err(_) => {
                    decoder.invalidate();
                    continue;
                }
            }
        }
        if let Some(index) = pending.next()
            && decoder.feed(packet[index], now)
        {
            led.set_high().unwrap();
            display = Display::Pulse(now);
        }
    }
}
