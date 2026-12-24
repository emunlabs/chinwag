//! In-memory TLS 1.3 rehearsal with mandatory client certificates.
#![forbid(unsafe_code)]
mod fixtures;

use fixtures::Fixtures;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, Connection, Error, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection, server::WebPkiClientVerifier, version::TLS13,
};
use std::io::{Read, Write};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const SERVER_NAME: &str = "receiver.test";
const MESSAGE: &[u8] = b"synthetic-packet-42:receiver-check";
const REPLY: &[u8] = b"synthetic-reply-42:delivery-confirmed";

#[derive(Clone, Copy, Debug)]
enum Case {
    Trusted,
    WrongName,
    UntrustedServer,
    UntrustedClient,
    NoClientCertificate,
}

fn endpoints(f: &Fixtures, case: Case) -> Result<(Connection, Connection)> {
    let mut roots = RootCertStore::empty();
    roots.add(match case {
        Case::UntrustedServer => f.client_root.clone(),
        _ => f.server_root.clone(),
    })?;
    let client =
        ClientConfig::builder_with_protocol_versions(&[&TLS13]).with_root_certificates(roots);
    let client = match case {
        Case::NoClientCertificate => client.with_no_client_auth(),
        _ => {
            let id = if matches!(case, Case::UntrustedClient) {
                &f.outsider
            } else {
                &f.client
            };
            client.with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key())?
        }
    };
    let name = if matches!(case, Case::WrongName) {
        "different.test"
    } else {
        SERVER_NAME
    };
    let mut roots = RootCertStore::empty();
    roots.add(f.client_root.clone())?;
    let verifier = WebPkiClientVerifier::builder(roots.into()).build()?;
    let server = ServerConfig::builder_with_protocol_versions(&[&TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![f.server.cert.clone()], f.server.key.clone_key())?;
    Ok((
        ClientConnection::new(client.into(), name.try_into()?)?.into(),
        ServerConnection::new(server.into())?.into(),
    ))
}

// Keep each direction intact so a marker crossing write boundaries is detectable.
fn transfer(from: &mut Connection, to: &mut Connection, link: &mut Vec<u8>) -> Result<()> {
    let start = link.len();
    while from.wants_write() {
        if from.write_tls(link)? == 0 {
            return Err("no progress writing TLS records".into());
        }
    }
    let mut records = &link[start..];
    while !records.is_empty() {
        if to.read_tls(&mut records)? == 0 {
            return Err("no progress reading TLS records".into());
        }
        to.process_new_packets()?;
    }
    Ok(())
}

#[derive(Debug)]
enum Peer {
    Client,
    Server,
}

fn handshake(
    client: &mut Connection,
    server: &mut Connection,
    link: &mut [Vec<u8>; 2],
) -> Result<Option<(Peer, Error)>> {
    for _ in 0..8 {
        if let Err(err) = transfer(client, server, &mut link[0]) {
            return Ok(Some((Peer::Server, *err.downcast::<Error>()?)));
        }
        if let Err(err) = transfer(server, client, &mut link[1]) {
            return Ok(Some((Peer::Client, *err.downcast::<Error>()?)));
        }
        if [&*client, &*server]
            .iter()
            .all(|p| !p.is_handshaking() && !p.wants_write())
        {
            return Ok(None);
        }
    }
    Err("handshake did not finish".into())
}

fn deliver(
    from: &mut Connection,
    to: &mut Connection,
    link: &mut Vec<u8>,
    data: &[u8],
) -> Result<()> {
    from.writer().write_all(data)?;
    transfer(from, to, link)?;
    let mut received = vec![0; data.len()];
    to.reader().read_exact(&mut received)?;
    if received != data {
        return Err("unexpected plaintext".into());
    }
    Ok(())
}

fn check_link(link: &[Vec<u8>; 2]) -> Result<()> {
    for wire in link {
        for marker in [MESSAGE, REPLY] {
            if wire.windows(marker.len()).any(|bytes| bytes == marker) {
                return Err("plaintext marker found on link".into());
            }
        }
    }
    Ok(())
}

fn check(f: &Fixtures, case: Case) -> Result<()> {
    let (mut client, mut server) = endpoints(f, case)?;
    let mut link = [Vec::new(), Vec::new()];
    if let Some((peer, err)) = handshake(&mut client, &mut server, &mut link)? {
        use CertificateError::{NotValidForName, NotValidForNameContext, UnknownIssuer};
        use Error::{InvalidCertificate, NoCertificatesPresented};
        match (case, &peer, &err) {
            (
                Case::WrongName,
                Peer::Client,
                InvalidCertificate(NotValidForNameContext { .. } | NotValidForName),
            )
            | (Case::UntrustedServer, Peer::Client, InvalidCertificate(UnknownIssuer))
            | (Case::UntrustedClient, Peer::Server, InvalidCertificate(UnknownIssuer))
            | (Case::NoClientCertificate, Peer::Server, NoCertificatesPresented) => {
                println!("{case:?} refused by {peer:?} during handshake ({err})");
                return Ok(());
            }
            _ => return Err(format!("{case:?}: unexpected rejection by {peer:?}: {err}").into()),
        }
    }
    if !matches!(case, Case::Trusted) {
        return Err(format!("{case:?} unexpectedly accepted").into());
    }
    for (conn, peer) in [(&client, &f.server.cert), (&server, &f.client.cert)] {
        if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || conn.peer_certificates().and_then(|chain| chain.first()) != Some(peer)
        {
            return Err("unexpected peer or protocol".into());
        }
    }
    deliver(&mut client, &mut server, &mut link[0], MESSAGE)?;
    deliver(&mut server, &mut client, &mut link[1], REPLY)?;
    check_link(&link)?;
    println!(
        "TLS 1.3 {:?} {:?} · both peers verified · request and reply matched · neither plaintext marker found on link",
        client
            .negotiated_cipher_suite()
            .ok_or("missing cipher suite")?
            .suite(),
        client
            .negotiated_key_exchange_group()
            .ok_or("missing group")?
            .name()
    );
    Ok(())
}

fn main() -> Result<()> {
    let fixtures = fixtures::generate()?;
    for case in [
        Case::Trusted,
        Case::WrongName,
        Case::UntrustedServer,
        Case::UntrustedClient,
        Case::NoClientCertificate,
    ] {
        check(&fixtures, case)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_round_trip_without_plaintext_markers() -> Result<()> {
        check(&fixtures::generate()?, Case::Trusted)
    }

    #[test]
    fn rejects_wrong_server_name() -> Result<()> {
        check(&fixtures::generate()?, Case::WrongName)
    }

    #[test]
    fn rejects_untrusted_server() -> Result<()> {
        check(&fixtures::generate()?, Case::UntrustedServer)
    }

    #[test]
    fn marker_check_detects_plaintext_in_either_direction() {
        for side in 0..2 {
            for marker in [MESSAGE, REPLY] {
                let mut link = [vec![0; 32], vec![1; 32]];
                link[side].extend_from_slice(marker);
                link[side].push(0);
                assert!(check_link(&link).is_err());
            }
        }
    }

    #[test]
    fn rejects_client_from_wrong_authority() -> Result<()> {
        check(&fixtures::generate()?, Case::UntrustedClient)
    }

    #[test]
    fn rejects_missing_client_certificate() -> Result<()> {
        check(&fixtures::generate()?, Case::NoClientCertificate)
    }
}
