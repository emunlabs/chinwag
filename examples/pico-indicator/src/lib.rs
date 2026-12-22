// SPDX-License-Identifier: Apache-2.0
//! A single fixed command. USB packets can split a line anywhere.
#![no_std]
#![forbid(unsafe_code)]

const COMMAND: &[u8] = b"CW1 LIGHT 1";
const FRAME_US: u64 = 500_000;
const PULSE_US: u64 = 400_000;
pub const ACK: &[u8] = b"CW1 OK\n";

#[derive(Default)]
pub struct Decoder {
    matched: usize,
    start: u64,
    discard: bool,
}

impl Decoder {
    /// A lost packet makes the rest of this line ambiguous.
    pub fn invalidate(&mut self) {
        self.discard = true;
    }

    /// Returns true exactly once at LF for a valid frame. Bad input poisons
    /// the whole line, including any valid-looking suffix, until the next LF.
    pub fn feed(&mut self, byte: u8, now_us: u64) -> bool {
        if self.matched != 0 && now_us.wrapping_sub(self.start) >= FRAME_US {
            self.discard = true;
        }
        if byte == b'\n' {
            let accepted = !self.discard && self.matched == COMMAND.len();
            *self = Self::default();
            return accepted;
        }
        if self.matched == 0 {
            self.start = now_us;
        }
        if !self.discard && COMMAND.get(self.matched) == Some(&byte) {
            self.matched += 1;
        } else {
            self.discard = true;
        }
        false
    }
}

#[derive(Default)]
pub enum Display {
    #[default]
    Idle,
    Pulse(u64),
    Reply(u64),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    Wait,
    Off,
    Reply,
}

impl Display {
    /// Poll between USB service calls. Always request LED-off on a separate
    /// iteration before attempting to queue the reply packet.
    pub fn advance(&mut self, now_us: u64) -> Action {
        match *self {
            Self::Idle => Action::Read,
            Self::Pulse(start) if now_us.wrapping_sub(start) < PULSE_US => Action::Wait,
            Self::Pulse(_) => {
                *self = Self::Reply(now_us);
                Action::Off
            }
            Self::Reply(start) if now_us.wrapping_sub(start) < 500_000 => Action::Reply,
            Self::Reply(_) => {
                *self = Self::Idle;
                Action::Read
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"CW1 LIGHT 1\n";

    fn frames(decoder: &mut Decoder, packet: &[u8], now: u64) -> usize {
        packet.iter().filter(|&&b| decoder.feed(b, now)).count()
    }

    #[test]
    fn all_packet_splits_emit_once_only_at_lf() {
        for split in 0..LINE.len() {
            let mut decoder = Decoder::default();
            assert_eq!(frames(&mut decoder, &LINE[..split], 0), 0);
            assert_eq!(frames(&mut decoder, &LINE[split..], 499_999), 1);
        }
        assert_eq!(ACK, b"CW1 OK\n");
    }

    #[test]
    fn malformed_lines_and_valid_suffixes_do_not_trigger() {
        let mut decoder = Decoder::default();
        for bad in [
            &b"\n"[..],
            b"CW1 LIGHT 1\r\n",
            b"CW1 LIGHT 2\n",
            b"cw1 light 1\n",
            b" CW1 LIGHT 1\n",
            b"CW1 LIGHT 1 \n",
            b"CW1 LIGHT 1\x00\n",
            b"CW1\nLIGHT 1\n",
            b"\xffCW1 LIGHT 1\n",
            b"CW1 LIGHT 1CW1 LIGHT 1\n",
        ] {
            assert_eq!(frames(&mut decoder, bad, 0), 0);
        }
        assert_eq!(frames(&mut decoder, LINE, 1), 1);
    }

    #[test]
    fn all_single_byte_alterations_fail() {
        for (index, &original) in LINE.iter().enumerate() {
            for value in 0..=255 {
                if original == value {
                    continue;
                }
                let mut decoder = Decoder::default();
                for (i, &byte) in LINE.iter().enumerate() {
                    assert!(!decoder.feed(if i == index { value } else { byte }, 0));
                }
            }
        }
    }

    #[test]
    fn overlong_line_discards_through_lf() {
        let mut decoder = Decoder::default();
        for _ in 0..100_000 {
            assert!(!decoder.feed(b'X', 0));
        }
        assert_eq!(frames(&mut decoder, LINE, 1), 0);
        assert_eq!(frames(&mut decoder, LINE, 2), 1);
    }

    #[test]
    fn partial_or_stale_line_never_triggers() {
        let mut decoder = Decoder::default();
        assert_eq!(frames(&mut decoder, COMMAND, 30), 0);
        assert!(!decoder.feed(b'\n', 500_030));
        assert_eq!(frames(&mut decoder, LINE, 500_031), 1);
        decoder.invalidate();
        assert_eq!(frames(&mut decoder, LINE, 500_032), 0);
        assert_eq!(frames(&mut decoder, LINE, 500_033), 1);
    }

    #[test]
    fn multiple_lines_are_independent() {
        let packet = b"CW1 LIGHT 1\nBAD\nCW1 LIGHT 1\n";
        assert_eq!(frames(&mut Decoder::default(), packet, 5), 2);
    }

    #[test]
    fn pulse_ends_before_reply_and_backpressure_is_bounded() {
        assert_eq!(Display::default().advance(0), Action::Read);
        let mut display = Display::Pulse(10);
        assert_eq!(display.advance(400_009), Action::Wait);
        assert_eq!(display.advance(400_010), Action::Off);
        assert_eq!(display.advance(400_011), Action::Reply);
        assert_eq!(display.advance(900_009), Action::Reply);
        assert_eq!(display.advance(900_010), Action::Read);
    }

    #[test]
    fn timer_wrap_does_not_extend_pulse() {
        let mut display = Display::Pulse(u64::MAX - 2);
        assert_eq!(display.advance(399_996), Action::Wait);
        assert_eq!(display.advance(399_997), Action::Off);
    }
}
