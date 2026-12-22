//! Dedicated bench display only. The host makes every policy decision.
//! This plaintext USB ACK is a status indication, not remote attestation.
use super::*;
use std::io::Read;
use std::time::Duration;

pub fn allowed(port: &str) -> bool {
    ["/dev/ttyACM", "/dev/cu.usbmodem"].iter().any(|prefix| {
        port.strip_prefix(prefix).is_some_and(|s| {
            !s.is_empty() && s.len() <= 40 && s.bytes().all(|c| c.is_ascii_alphanumeric())
        })
    })
}
fn issue(port: &mut (impl Write + Read)) -> Result<()> {
    port.write_all(b"CW1 LIGHT 1\n")?;
    port.flush()?;
    let mut ack = [0; 7];
    port.read_exact(&mut ack)?;
    if &ack != b"CW1 OK\n" {
        return Err("missing acknowledgment".into());
    }
    Ok(())
}
pub fn pulse(path: &str) -> Result<()> {
    if !allowed(path) {
        return Err("select a dedicated Pico serial device".into());
    }
    let mut port = serialport::new(path, 115_200)
        .timeout(Duration::from_secs(4))
        .open()?;
    port.clear(serialport::ClearBuffer::Input)?;
    issue(&mut port)
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Sink {
        sent: Vec<u8>,
        reply: io::Cursor<Vec<u8>>,
    }
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.sent.extend(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Read for Sink {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.reply.read(b)
        }
    }
    #[test]
    fn no_retry_even_on_ambiguous_ack() {
        for (reply, ok) in [
            ("CW1 OK\n", true),
            ("CW1 NO\n", false),
            ("", false),
            ("CW1 O", false),
        ] {
            let mut sink = Sink {
                sent: Vec::new(),
                reply: io::Cursor::new(reply.as_bytes().to_vec()),
            };
            assert_eq!(issue(&mut sink).is_ok(), ok);
            assert_eq!(sink.sent, b"CW1 LIGHT 1\n");
        }
        assert!(allowed("/dev/ttyACM0"));
        assert!(allowed("/dev/cu.usbmodem1201"));
        assert!(!allowed("/dev/ttyACM1/../../random"));
        assert!(!allowed("/tmp/log"));
    }
}

#[cfg(test)]
#[test]
fn pseudo_terminal_observes_one_request_and_ack() -> Result<()> {
    use serialport::{SerialPort, TTYPort};
    let (mut emulator, mut controller) = TTYPort::pair()?;
    emulator.set_timeout(Duration::from_secs(3))?;
    controller.set_timeout(Duration::from_secs(3))?;
    std::thread::scope(|s| {
        let lamp = s.spawn(|| {
            let mut bytes = [0; 12];
            emulator.read_exact(&mut bytes)?;
            assert_eq!(&bytes, b"CW1 LIGHT 1\n");
            emulator.write_all(b"CW1 OK\n")?;
            emulator.flush()
        });
        let result = issue(&mut controller);
        lamp.join().unwrap()?;
        result
    })
}
