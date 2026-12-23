# Pico 2 indicator for Permission to Act

A [wired Raspberry Pi Pico 2](https://www.raspberrypi.com/documentation/microcontrollers/pico-series.html), with or without headers, shows the verifier's decision on its onboard GP25 LED. No breadboard or external wiring is required. Use the RP2350 board without Wi-Fi. If the board says **Pico 2 W**, use [the Pico 2 W build](../pico2w-indicator/) instead. It drives the LED through a different chip.

The [Permission to Act host](../permission-to-act/) checks signed requests, keeps replay state and signs its own report. This USB display has no signing key, identity check or replay protection. Anyone with write access to its serial port can trigger the LED. Keep it on a dedicated bench link.

## Test on your computer

From the repository root, use Rust 1.97.1 to test the parser and pulse logic. No board or picotool is needed.

```sh
cd examples/pico-indicator
cargo test --locked --lib
```

## Build the image

Stay in this directory. The firmware build needs the Arm target. Converting the resulting ELF image to UF2 also requires [Raspberry Pi picotool](https://github.com/raspberrypi/picotool) 2.3.1 on PATH.

```sh
rustup target add thumbv8m.main-none-eabihf
cargo build --release --locked --target thumbv8m.main-none-eabihf
picotool uf2 convert target/thumbv8m.main-none-eabihf/release/pico-indicator \
  -t elf chinwag-pico2.uf2 --family rp2350-arm-s --platform rp2350 --abs-block
picotool info -a chinwag-pico2.uf2
shasum -a 256 chinwag-pico2.uf2
```

If you set `CARGO_TARGET_DIR`, use that directory in place of `target`. On Linux, `sha256sum chinwag-pico2.uf2` also works. Check the resulting file against the trusted checksum for that build before copying it.

The image targets the Cortex-M33. The absolute block is picotool's RP2350-E10 workaround. “ARM Secure” in picotool describes the boot architecture. The image does not enable or demonstrate authenticated secure boot.

## Install on a dedicated test board

Flashing replaces the board’s current program. Preserve anything you need first.

1. Disconnect the Pico 2 and hold **BOOTSEL** while plugging it into the computer with a data-capable Micro USB cable.
2. Release BOOTSEL when the **RP2350** storage volume appears. Confirm the board and volume before copying anything.
3. Copy just `chinwag-pico2.uf2` to that volume. When the board reboots, the storage volume should disappear and a USB CDC serial port should appear. Expect the LED to be off.
4. Identify the newly attached port, typically `/dev/ttyACM0` on Linux or `/dev/cu.usbmodem…` on macOS. The USB product string is **Chinwag Pico 2 Indicator**. Only one program should have the port open. The prototype uses the example USB IDs from [rp-hal](https://github.com/rp-rs/rp-hal/blob/main/rp235x-hal-examples/src/bin/usb.rs). They are unsuitable for product identification or distribution as a commercial USB device.
5. Use a fresh, unexpired `LIGHT 1` package authorized for `approve-pico` by the host example. On the verifier, supply the approved request, a new receipt file and the selected port.

```sh
"${app:?set absolute path to room-light}" apply-pico "${device_dir:?}" "${request:?}" "${receipt:?}" "${port:?}"
```

The Pico should blink once. Record the physical observation separately from the host's acknowledgment. If a timeout or disconnect happens, treat the result as unknown. Never automatically resend an uncertain command.

## USB contract

Use raw USB CDC ACM at 115200 8N1 with echo and newline conversion disabled. Keep the port open through the response.

| Event | Expected result |
|---|---|
| Exact ASCII `CW1 LIGHT 1` followed by one LF | One nominal 400 ms pulse, then `CW1 OK` followed by one LF |
| CRLF, wrong channel, leading or trailing spaces, other bytes or overlong line | No pulse or reply |
| Incomplete frame | No action. A line taking 500 ms or longer to reach LF is discarded through that LF. |
| USB reset or DTR transition | Discard pending input and return the LED to off. A pulse already in progress can be interrupted. |

Each accepted line is a new command. Wait for the acknowledgment before sending another. The host uses a four-second timeout. The [USB peripheral](https://docs.rs/rp235x-hal/0.4.0/rp235x_hal/usb/) stays polled throughout the pulse. The firmware stops trying to queue an acknowledgment after 500 ms of endpoint backpressure.

## Bench acceptance

Confirm a dark startup and no effect from malformed lines. Observe one pulse followed by one acknowledgment for a fresh accepted command. Confirm a replay is rejected **at the host** with no USB write. Restart the host with its state intact and repeat the replay check. Finally, observe a fresh authorized command to rule out a disconnected indicator. Host tests and a decoded UF2 alone cannot establish any physical result.
