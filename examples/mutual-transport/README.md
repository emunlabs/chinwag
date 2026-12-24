# Mutual TLS in memory

Can each endpoint refuse the wrong peer before exchanging a message? This example connects two rustls state machines in one process. They exchange TLS records through two byte buffers. It opens no sockets, starts no listeners and contacts no devices.

## Run

Use a Unix host with Rust 1.97.1, a C toolchain for ring, the locked Cargo dependencies already cached, and an OpenSSL CLI supporting `req -CA` and `-noenc`. Use `OPENSSL_BIN` to select an absolute path if the default `openssl` is unsuitable. From this directory run

```sh
cargo +1.97.1 run --offline --locked
```

The program reports the negotiated TLS version, cipher suite and key exchange group, then shows the four refusals. It exits unsuccessfully if any outcome, rejecting endpoint or rejection reason differs from expectations.

| Scenario | Expected result |
| --- | --- |
| Trusted peers | Both verify the expected leaf certificates. The synthetic request and reply arrive intact. |
| Wrong server name | The client requests `different.test` and rejects the certificate for `receiver.test`. |
| Untrusted server | The client rejects the server certificate's issuer. |
| Unauthorized client | The server rejects a client certificate issued by the wrong authority. |
| Missing client certificate | The server requires a certificate and refuses the handshake. |

Run `cargo +1.97.1 test --offline --locked` for the five scenarios and a control test that deliberately inserts each plaintext marker into each captured direction.

## What the checks cover

OpenSSL generates two independent test authorities and three disposable P-256 leaf identities. Their files live in a temporary directory with mode 0700. The program removes the directory before starting the handshakes. Abrupt termination during fixture generation can leave temporary files behind. Never use these fixtures as persistent credentials.

The client trusts the server authority and checks the requested DNS name. The server trusts the client authority and requires a client certificate. The unauthorized client has a client-authentication certificate from the server authority. The untrusted-server case gives the client the wrong root. Each scenario gets fresh connection state. Only the successful case sends application data, after both handshakes and peer checks complete.

The example uses TLS 1.3 with rustls 0.23.46 and its ring provider. It demonstrates classical key exchange. It scans the full captured bytes in both directions for the exact request and reply markers. That observation covers these two strings in this run. TLS handshake metadata can still be visible.

This is a transport exercise. It leaves application authorization, replay handling, production certificate management and process isolation outside its scope.
