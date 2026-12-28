//! Loopback HTTPS/WebSocket coordinator for room v2 tests, shared with `chinwag-cli`.
//! It writes the signing preimages out independently of the client codec. Not a real coordinator.

use chinwag_pqc::mldsa::{MlDsa65PublicKey, MlDsa65Seed, MlDsa65Signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    time::{SystemTime, UNIX_EPOCH},
};

type Tls = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

#[derive(Default)]
struct State {
    issued: u64,
    frames: BTreeMap<String, String>,
    sockets: BTreeMap<String, mpsc::Sender<String>>,
}

struct Shared {
    seed: MlDsa65Seed,
    actors: BTreeMap<String, MlDsa65PublicKey>,
    /// Applied to a stored advertisement before the coordinator signs and pushes it.
    tamper: Option<fn(&mut Value)>,
    state: Mutex<State>,
    seen: Mutex<Vec<String>>,
}

pub struct MockCoordinator {
    pub origin: String,
    shared: Arc<Shared>,
}

pub fn sha(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Trusts only the synthetic loopback certificate.
pub fn client_tls() -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            include_bytes!("fixtures/test-root.der").to_vec(),
        ))
        .unwrap();
    rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth()
}

impl MockCoordinator {
    pub fn start(
        seed: MlDsa65Seed,
        actors: [MlDsa65PublicKey; 2],
        tamper: Option<fn(&mut Value)>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("https://{}/", listener.local_addr().unwrap());
        let shared = Arc::new(Shared {
            seed,
            actors: actors.map(|key| (sha(key.as_bytes()), key)).into(),
            tamper,
            state: Mutex::default(),
            seen: Mutex::default(),
        });
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(
                include_bytes!("fixtures/test-server.der").to_vec(),
            )],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                include_bytes!("fixtures/test-server.pkcs8.der").to_vec(),
            )),
        )
        .unwrap();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (config, accepted) = (Arc::new(config), shared.clone());
        std::thread::spawn(move || {
            for tcp in listener.incoming().map_while(Result::ok) {
                let connection = rustls::ServerConnection::new(config.clone()).unwrap();
                let shared = accepted.clone();
                std::thread::spawn(move || shared.serve(Tls::new(connection, tcp)));
            }
        });
        Self { origin, shared }
    }

    /// Every request path received so far.
    pub fn seen(&self) -> Vec<String> {
        self.shared.seen.lock().unwrap().clone()
    }
}

impl Shared {
    fn serve(&self, mut tls: Tls) -> Option<()> {
        let mut request = Vec::new();
        let mut byte = [0];
        while !request.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut byte).ok()?;
            request.push(byte[0]);
        }
        let head = String::from_utf8(request).ok()?;
        let path = head.split(' ').nth(1)?.to_owned();
        let headers: BTreeMap<String, String> = head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "))
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
            .collect();
        self.seen.lock().unwrap().push(path.clone());
        let length = headers
            .get("content-length")
            .map_or(0, |n| n.parse().unwrap());
        let mut body = vec![0; length];
        tls.read_exact(&mut body).ok()?;
        let reply = match path.as_str() {
            "/room/genesis/v2/challenge" => self.challenge(serde_json::from_slice(&body).ok()?),
            "/room/genesis/v2/peer" => {
                self.authenticate(&headers, "advertise");
                self.store(serde_json::from_slice(&body).ok()?)
            }
            "/room/genesis/v2/ws" => {
                self.authenticate(&headers, "attach");
                return self.socket(tls, &headers);
            }
            _ => {
                let _ = tls.write_all(b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n");
                return None;
            }
        }
        .to_string();
        let head = format!(
            "HTTP/1.1 200 OK\r\ncf-ray: mock-ray\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        tls.write_all((head + &reply).as_bytes()).ok()?;
        tls.conn.send_close_notify();
        tls.flush().ok()
    }

    fn challenge(&self, request: Value) -> Value {
        let mut state = self.state.lock().unwrap();
        state.issued += 1;
        let session = request["session_id"]
            .as_str()
            .map_or_else(|| sha(format!("session{}", state.issued)), str::to_owned);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        json!({
            "v": 2, "room": "genesis", "actor_id": request["actor_id"],
            "operation": request["operation"], "session_id": session,
            "nonce": sha(format!("nonce{}", state.issued)),
            // Successive renewals must extend the expiry even within one second.
            "expiry_unix": now.as_secs() + 60 + state.issued,
        })
    }

    fn authenticate(&self, headers: &BTreeMap<String, String>, operation: &str) {
        let get = |name: &str| headers[&format!("chinwag-{name}")].as_str();
        assert_eq!(get("operation"), operation);
        let message = format!(
            "chinwag-do-auth/v2\nroom=genesis\nactor={}\noperation={operation}\nsession={}\nnonce={}\nexpiry={}\n",
            get("actor"),
            get("session"),
            get("nonce"),
            get("expiry")
        );
        let signature = MlDsa65Signature::from_b64url(get("signature")).unwrap();
        self.actors[get("actor")]
            .verify_raw(message.as_bytes(), &signature)
            .unwrap();
    }

    fn receipt(&self, ad: &Value) -> Value {
        let text = |name: &str| ad[name].as_str().unwrap();
        let common = format!(
            "v=2\nroom=genesis\nactor={}\nsession={}\nnonce={}\nrevision={}\nexpiry={}\n",
            text("actor_id"),
            text("session_id"),
            text("challenge_nonce"),
            ad["revision"],
            ad["expiry_unix"]
        );
        let addresses = ad["direct_addresses"].as_array().unwrap();
        let mut message = format!(
            "chinwag-room-peer/v2\n{common}node_id={}\naddresses_count={}\n",
            text("node_id"),
            addresses.len()
        );
        for address in addresses {
            message += &format!("addr={}\n", address.as_str().unwrap());
        }
        message += &format!("pqc_peer_kem_sha256={}\n", sha(text("pqc_peer_kem_json")));
        let (hash, id) = (sha(message), sha(self.seed.verifying_key().as_bytes()));
        let signed = format!(
            "chinwag-peer-stored/v2\n{common}advertisement_sha256={hash}\ncoordinator_key_id={id}\n"
        );
        json!({
            "v": 2, "domain": "chinwag-peer-stored/v2", "actor_id": ad["actor_id"],
            "session_id": ad["session_id"], "challenge_nonce": ad["challenge_nonce"],
            "revision": ad["revision"], "expiry_unix": ad["expiry_unix"],
            "advertisement_sha256": hash, "coordinator_key_id": id,
            "signature_mldsa65_b64u": self.seed.sign_raw(signed.as_bytes()).unwrap().to_b64url(),
        })
    }

    fn store(&self, mut ad: Value) -> Value {
        let actor = ad["actor_id"].as_str().unwrap().to_owned();
        let stored = json!({"stored": true, "receipt": self.receipt(&ad)});
        if let Some(tamper) = self.tamper {
            tamper(&mut ad);
        }
        let receipt = self.receipt(&ad);
        let frame = json!({
            "kind": "peer_advertisement_v2", "advertisement": ad, "receipt": receipt,
        })
        .to_string();
        let mut state = self.state.lock().unwrap();
        for (other, socket) in &state.sockets {
            if other != &actor {
                let _ = socket.send(frame.clone());
            }
        }
        state.frames.insert(actor, frame);
        stored
    }

    fn socket(&self, mut tls: Tls, headers: &BTreeMap<String, String>) -> Option<()> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let key = headers["sec-websocket-key"].clone() + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
        let accept = STANDARD.encode(ws_sha1(key.as_bytes()));
        let reply = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\ncf-ray: mock-ray\r\n\r\n"
        );
        tls.write_all(reply.as_bytes()).ok()?;
        tls.flush().ok()?;
        let (send, frames) = mpsc::channel();
        {
            let mut state = self.state.lock().unwrap();
            let actor = &headers["chinwag-actor"];
            for (other, frame) in &state.frames {
                if other != actor {
                    send.send(frame.clone()).unwrap();
                }
            }
            state.sockets.insert(actor.clone(), send);
        }
        for frame in frames {
            let length = u16::try_from(frame.len()).unwrap().to_be_bytes();
            tls.write_all(&[0x81, 126, length[0], length[1]]).ok()?;
            tls.write_all(frame.as_bytes()).ok()?;
            tls.flush().ok()?;
        }
        Some(())
    }
}

/// Self-contained RFC 6455 Sec-WebSocket-Accept SHA-1 digest for test-only mock handshake.
fn ws_sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, b) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdc),
                _ => (b ^ c ^ d, 0xca62c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
