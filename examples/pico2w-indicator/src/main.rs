// SPDX-License-Identifier: Apache-2.0
//! Pico 2 W USB indicator. The Pi is the verifier.
#![no_std]
#![no_main]
use chinwag_pico2w::{ACK, Action, Decoder, Display};
use cyw43::aligned_bytes;
use cyw43_pio::{PioSpi, RM2_CLOCK_DIVIDER};
use embassy_futures::{
    join::join,
    select::{Either, select},
};
use embassy_rp::{
    bind_interrupts, dma,
    gpio::{Level, Output},
    peripherals::{DMA_CH0, PIO0, USB},
    pio, usb,
};
use embassy_time::{Duration, Instant, Timer, with_timeout};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};

bind_interrupts!(struct Irqs {
    PIO0_IRQ_0 => pio::InterruptHandler<PIO0>;
    DMA_IRQ_0 => dma::InterruptHandler<DMA_CH0>;
    USBCTRL_IRQ => usb::InterruptHandler<USB>;
});

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}
fn now() -> u64 {
    Instant::now().as_micros()
}

#[embassy_executor::main]
async fn main(_spawner: embassy_executor::Spawner) {
    let p = embassy_rp::init(Default::default());
    let mut watchdog = embassy_rp::watchdog::Watchdog::new(p.WATCHDOG);
    let timeout = Duration::from_secs(4);
    watchdog.start(timeout);
    // Pico 2 W routes its LED through WL_GPIO0. GP25 is SPI chip select.
    let power = Output::new(p.PIN_23, Level::Low);
    let cs = Output::new(p.PIN_25, Level::High);
    let mut pio = pio::Pio::new(p.PIO0, Irqs);
    let spi = PioSpi::new(
        &mut pio.common,
        pio.sm0,
        RM2_CLOCK_DIVIDER,
        pio.irq0,
        cs,
        p.PIN_24,
        p.PIN_29,
        dma::Channel::new(p.DMA_CH0, Irqs),
    );
    let mut chip = cyw43::State::new();
    let (_unused, mut led, runner) = cyw43::new(
        &mut chip,
        power,
        spi,
        aligned_bytes!("../radio/43439A0.bin"),
        aligned_bytes!("../radio/nvram_rp2040.bin"),
    )
    .await;
    let indicator = async {
        led.init(aligned_bytes!("../radio/43439A0_clm.bin")).await;
        led.gpio_set(0, false).await;
        let mut cfg = embassy_usb::Config::new(0x16c0, 0x27dd);
        cfg.product = Some("Chinwag Pico 2 W Indicator");
        cfg.max_packet_size_0 = 64;
        cfg.max_power = 250;
        let (mut descriptor, mut bos, mut control) = ([0; 256], [0; 256], [0; 64]);
        let mut cdc = State::new();
        let mut builder = embassy_usb::Builder::new(
            usb::Driver::new(p.USB, Irqs),
            cfg,
            &mut descriptor,
            &mut bos,
            &mut [],
            &mut control,
        );
        let (mut tx, mut rx, line) =
            CdcAcmClass::new(&mut builder, &mut cdc, 64).split_with_control();
        let mut device = builder.build();
        let serve = async {
            let mut packet = [0; 64];
            let mut decoder = Decoder::default();
            let mut dtr = false;
            loop {
                watchdog.feed(timeout);
                // Do not touch an unconfigured RP USB endpoint. Opening the CDC
                // port asserts DTR. While closed, yield to enumeration and feed
                // the watchdog without leaving a partially received command.
                if !line.dtr() {
                    dtr = false;
                    decoder = Decoder::default();
                    let _ = with_timeout(Duration::from_millis(250), line.control_changed()).await;
                    continue;
                }
                // Poll control edges separately so a new opener can't finish a stale frame.
                let event = select(line.control_changed(), rx.read_packet(&mut packet));
                let n = match with_timeout(Duration::from_millis(250), event).await {
                    Err(_) => continue,
                    Ok(Either::First(())) => {
                        if dtr != line.dtr() {
                            decoder = Decoder::default();
                            dtr = line.dtr();
                        }
                        continue;
                    }
                    Ok(Either::Second(Err(_))) => {
                        decoder = Decoder::default();
                        dtr = false;
                        let _ =
                            with_timeout(Duration::from_millis(250), rx.wait_connection()).await;
                        continue;
                    }
                    Ok(Either::Second(Ok(n))) => n,
                };
                if dtr != line.dtr() {
                    decoder = Decoder::default();
                    dtr = line.dtr();
                }
                if !dtr {
                    continue;
                }
                for &b in &packet[..n] {
                    watchdog.feed(timeout);
                    if !decoder.feed(b, now()) {
                        continue;
                    }
                    led.gpio_set(0, true).await;
                    let mut display = Display::Pulse(now());
                    while line.dtr() && display.advance(now()) == Action::Wait {
                        Timer::after_millis(2).await;
                    }
                    led.gpio_set(0, false).await;
                    if !line.dtr() || display.advance(now()) != Action::Reply {
                        decoder = Decoder::default();
                        break;
                    }
                    // A lost ACK is ambiguous. Do not repeat a pulse or retry a write.
                    if !matches!(
                        with_timeout(Duration::from_millis(450), tx.write_packet(ACK)).await,
                        Ok(Ok(()))
                    ) {
                        decoder = Decoder::default();
                        break;
                    }
                }
            }
        };
        join(device.run(), serve).await;
    };
    join(runner.run(), indicator).await;
}
