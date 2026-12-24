//! Only fixture creation touches the filesystem. No pre-existing keys or roots.
use super::Result;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

type Cert = CertificateDer<'static>;

pub struct Identity {
    pub cert: Cert,
    pub key: PrivateKeyDer<'static>,
}

pub struct Fixtures {
    pub server_root: Cert,
    pub client_root: Cert,
    pub server: Identity,
    pub client: Identity,
    pub outsider: Identity,
}

fn issue(dir: &Path, name: &str, issuer: Option<&str>, purpose: &str) -> Result<Cert> {
    let mut cmd = Command::new(env::var_os("OPENSSL_BIN").unwrap_or_else(|| "openssl".into()));
    cmd.current_dir(dir)
        .env("OPENSSL_CONF", dir.join("openssl.cnf"))
        .args(["req", "-new", "-x509", "-noenc", "-days", "1", "-sha256"])
        .args(["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"])
        .args(["-subj", &format!("/CN={name}")])
        .args([
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.pem"),
        ]);
    if let Some(ca) = issuer {
        cmd.args(["-CA", &format!("{ca}.pem"), "-CAkey", &format!("{ca}.key")])
            .args(["-addext", "basicConstraints=critical,CA:FALSE"])
            .args(["-addext", "keyUsage=critical,digitalSignature"])
            .args(["-addext", &format!("extendedKeyUsage={purpose}")])
            .args(["-addext", &format!("subjectAltName=DNS:{name}")]);
    } else {
        cmd.args(["-addext", "basicConstraints=critical,CA:TRUE,pathlen:0"])
            .args(["-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
    }
    let output = cmd.output()?;
    if !output.status.success() {
        return Err(format!(
            "OpenSSL failed issuing {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(Cert::from_pem_file(dir.join(format!("{name}.pem")))?)
}

pub fn generate() -> Result<Fixtures> {
    let temp = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let dir = temp.path();
    fs::write(
        dir.join("openssl.cnf"),
        "[req]\ndistinguished_name=dn\n[dn]\n",
    )?;
    let leaf = |name: &str, issuer, purpose| -> Result<Identity> {
        Ok(Identity {
            cert: issue(dir, name, Some(issuer), purpose)?,
            key: PrivateKeyDer::from_pem_file(dir.join(format!("{name}.key")))?,
        })
    };
    let fixtures = Fixtures {
        server_root: issue(dir, "server-ca", None, "")?,
        client_root: issue(dir, "client-ca", None, "")?,
        server: leaf(super::SERVER_NAME, "server-ca", "serverAuth")?,
        client: leaf("sender.test", "client-ca", "clientAuth")?,
        // Valid for client authentication, but issued by the wrong authority.
        outsider: leaf("outsider.test", "server-ca", "clientAuth")?,
    };
    temp.close()?;
    Ok(fixtures)
}
