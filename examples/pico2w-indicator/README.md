# Permission to Act on a Raspberry Pi Pico 2 W

Use a USB data cable to show a decision from the [Permission to Act host](../permission-to-act/#optional-dedicated-usb-indicator). The Pi 5 or Mac checks the signed request and records the approval ID. The Pico 2 W flashes its onboard LED for about 400 ms when it gets the fixed command.

**Check the printed board name first.** This build drives the LED through the CYW43439 chip. For a Pico 2 without the W, use [the GP25 firmware](../pico-indicator/) instead. Both boards use the [same decoder and pulse tests](../pico-indicator/src/lib.rs). Keep both directories in the checkout.

## Build on macOS or Linux

Start from the repository root. Host tests need only Rust. The firmware build also needs Bash, curl, shasum or sha256sum, and [picotool](https://github.com/raspberrypi/picotool) on PATH. The demo used Rust 1.97.1 and picotool 2.3.1.

```sh
cd examples/pico2w-indicator
cargo test --lib --locked
rustup target add thumbv8m.main-none-eabihf
bash build.sh
```

The script downloads three missing chip inputs from a [pinned Embassy revision](https://github.com/embassy-rs/embassy/tree/50c6aac5b9b3b0af18f5a7d61725cc8e4d1f7acb/cyw43-firmware), verifies [their SHA-256 values](radio/SHA256SUMS), builds the Arm image and checks its UF2 layout and USB identity. See the [upstream binary license](https://github.com/embassy-rs/embassy/blob/50c6aac5b9b3b0af18f5a7d61725cc8e4d1f7acb/cyw43-firmware/LICENSE-permissive-binary-license-1.0.txt) before redistributing the resulting image. Chip initialization controls the LED. No Wi-Fi credentials or network connection are required on the board.

The output is `target/chinwag-pico2w.uf2` under this example, or in `CARGO_TARGET_DIR` if set. The reference build produced SHA-256 `2883a0121732c0777b8ca3b5939defc4d242df482ef0b71f389b92c05c80f4c7`. If you expected that build and the digest differs, check the toolchain and inputs before flashing.

## Use a dedicated board

1. Building leaves hardware untouched. Flashing replaces the existing program. Connect just the intended Pico 2 W while holding BOOTSEL, then release. Identify the newly mounted RP2350 boot volume. Its name alone cannot distinguish the two models.
2. Copy only the W image to that volume. After the board restarts, look for the USB serial product **Chinwag Pico 2 W Indicator** with the LED off. Identify its actual serial port. The product name is only a setup aid.
3. Follow the [host commands](../permission-to-act/#optional-dedicated-usb-indicator) using that port. Keep the serial connection dedicated to the host. Confirm a fresh approval produces one pulse, a replay produces none, and a new approval works after restart. Watch the LED independently.

The indicator waits for the serial port’s DTR signal. Each complete `CW1 LIGHT 1` line with a single LF can trigger a pulse. The board turns off the LED before sending `CW1 OK` followed by LF. Anyone able to write to this serial port can trigger it. A USB reply cannot prove a physical flash or authenticate the board. Treat a missing acknowledgment as an unknown outcome and inspect the bench before trying again.
