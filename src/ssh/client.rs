use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client;
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::db::Database;
use crate::db::models::{AuthType, HostRecord};
use crate::error::{AppError, AppResult, HostKeyMismatchInfo};
use crate::security::vault::VaultManager;
use crate::ssh::known_hosts::{HostKeyVerifyOutcome, verify_host_key_tofu};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone)]
pub struct AegisSshHandler {
    host_id: String,
    hostname: String,
    port: u16,
    db: Database,
    pin: Option<String>,
    mismatch_slot: Arc<Mutex<Option<HostKeyMismatchInfo>>>,
    verified_key_slot: Arc<Mutex<Option<(String, String)>>>,
}

impl AegisSshHandler {
    pub fn new(host_id: String, hostname: String, port: u16, db: Database) -> Self {
        Self {
            host_id,
            hostname,
            port,
            db,
            pin: None,
            mismatch_slot: Arc::new(Mutex::new(None)),
            verified_key_slot: Arc::new(Mutex::new(None)),
        }
    }

    pub fn mismatch_slot(&self) -> Arc<Mutex<Option<HostKeyMismatchInfo>>> {
        self.mismatch_slot.clone()
    }

    pub fn verified_key_slot(&self) -> Arc<Mutex<Option<(String, String)>>> {
        self.verified_key_slot.clone()
    }
}

impl client::Handler for AegisSshHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // API credentials must never be offered under TOFU. Check the explicit
        // pin before invoking any mechanism capable of recording a new key.
        if let Some(pin) = self.pin.as_ref() {
            let key = server_public_key.public_key();
            let fp = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
            if &fp != pin {
                return Ok(false);
            }
            let Ok(Some(h)) = self
                .db
                .get_known_host(self.hostname.clone(), self.port)
                .await
            else {
                return Ok(false);
            };
            if h.fingerprint != fp || h.algorithm != key.algorithm().as_str() {
                return Ok(false);
            }
            if let Ok(mut slot) = self.verified_key_slot.lock() {
                *slot = Some((h.algorithm, fp));
                return Ok(true);
            }
            return Ok(false);
        }
        match verify_host_key_tofu(
            &self.db,
            &self.host_id,
            &self.hostname,
            self.port,
            server_public_key,
        )
        .await
        {
            Ok(HostKeyVerifyOutcome::Trusted {
                algorithm,
                fingerprint,
                ..
            }) => {
                if let Ok(mut guard) = self.verified_key_slot.lock() {
                    *guard = Some((algorithm, fingerprint));
                }
                Ok(true)
            }
            Ok(HostKeyVerifyOutcome::Mismatch(info)) => {
                if let Ok(mut guard) = self.mismatch_slot.lock() {
                    *guard = Some(info);
                }
                Ok(false)
            }
            Err(err) => {
                tracing::error!(error = %err, "TOFU verification DB error");
                Ok(false)
            }
        }
    }
}

pub struct ConnectedHandle {
    pub handle: client::Handle<AegisSshHandler>,
    pub algorithm: String,
    pub fingerprint: String,
}

fn default_client_config() -> Arc<client::Config> {
    Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(20)),
        keepalive_max: 3,
        ..Default::default()
    })
}

pub async fn connect_and_authenticate(
    host: &HostRecord,
    jump_handle: Option<&client::Handle<AegisSshHandler>>,
    db: &Database,
    vault: &VaultManager,
) -> AppResult<ConnectedHandle> {
    connect_pinned(host, jump_handle, db, vault, None).await
}
pub(crate) async fn connect_pinned(
    host: &HostRecord,
    jump_handle: Option<&client::Handle<AegisSshHandler>>,
    db: &Database,
    vault: &VaultManager,
    pin: Option<String>,
) -> AppResult<ConnectedHandle> {
    let mut handler = AegisSshHandler::new(
        host.id.clone(),
        host.hostname.clone(),
        host.port,
        db.clone(),
    );
    handler.pin = pin;
    let mismatch_slot = handler.mismatch_slot();
    let verified_key_slot = handler.verified_key_slot();
    let config = default_client_config();

    let connect_res = match jump_handle {
        None => {
            let addr = if host.hostname.contains(':') && !host.hostname.starts_with('[') {
                format!("[{}]:{}", host.hostname, host.port)
            } else {
                format!("{}:{}", host.hostname, host.port)
            };
            let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| AppError::Ssh(format!("TCP connection to {addr} timed out")))?
                .map_err(|e| AppError::Ssh(format!("TCP connection to {addr} failed: {e}")))?;
            let _ = tcp.set_nodelay(true);
            timeout(
                CONNECT_TIMEOUT,
                client::connect_stream(config, tcp, handler),
            )
            .await
            .map_err(|_| AppError::Ssh(format!("SSH handshake with {addr} timed out")))?
        }
        Some(jump) => {
            let tunnel = timeout(
                CONNECT_TIMEOUT,
                jump.channel_open_direct_tcpip(
                    &host.hostname,
                    u32::from(host.port),
                    "127.0.0.1",
                    0,
                ),
            )
            .await
            .map_err(|_| {
                AppError::Ssh(format!(
                    "ProxyJump tunnel to {}:{} timed out",
                    host.hostname, host.port
                ))
            })?
            .map_err(|e| {
                AppError::Ssh(format!(
                    "ProxyJump direct-tcpip to {}:{} failed: {e}",
                    host.hostname, host.port
                ))
            })?;

            timeout(
                CONNECT_TIMEOUT,
                client::connect_stream(config, tunnel.into_stream(), handler),
            )
            .await
            .map_err(|_| {
                AppError::Ssh(format!(
                    "SSH handshake via ProxyJump to {}:{} timed out",
                    host.hostname, host.port
                ))
            })?
        }
    };

    let mut handle = match connect_res {
        Ok(h) => h,
        Err(err) => {
            if let Ok(mut guard) = mismatch_slot.lock()
                && let Some(info) = guard.take()
            {
                return Err(AppError::host_key_mismatch(info));
            }
            return Err(AppError::Ssh(format!(
                "SSH handshake failed for {}:{}: {err}",
                host.hostname, host.port
            )));
        }
    };

    timeout(
        CONNECT_TIMEOUT,
        authenticate_handle(&mut handle, host, vault),
    )
    .await
    .map_err(|_| AppError::Ssh("SSH authentication timed out".into()))??;

    let (algorithm, fingerprint) = verified_key_slot
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .unwrap_or_else(|| ("unknown".to_string(), "unknown".to_string()));

    Ok(ConnectedHandle {
        handle,
        algorithm,
        fingerprint,
    })
}

async fn authenticate_handle(
    handle: &mut client::Handle<AegisSshHandler>,
    host: &HostRecord,
    vault: &VaultManager,
) -> AppResult<()> {
    match host.auth_type {
        AuthType::Password => {
            let enc_pw = host.encrypted_password.as_deref().ok_or_else(|| {
                AppError::BadRequest(format!("Host '{}' has no password configured", host.name))
            })?;
            let aad = format!("host:{}:password", host.id);
            let password = vault.decrypt(aad.as_bytes(), enc_pw).await?;

            let auth_res = handle
                .authenticate_password(&host.username, password.as_str())
                .await
                .map_err(|e| AppError::Ssh(format!("Password authentication error: {e}")))?;

            if !auth_res.success() {
                return Err(AppError::Ssh(format!(
                    "Password authentication rejected for {}@{}:{}",
                    host.username, host.hostname, host.port
                )));
            }
            Ok(())
        }
        AuthType::PrivateKey => {
            let enc_key = host.encrypted_private_key.as_deref().ok_or_else(|| {
                AppError::BadRequest(format!(
                    "Host '{}' has no private key configured",
                    host.name
                ))
            })?;
            let key_aad = format!("host:{}:private_key", host.id);
            let private_key_pem = vault.decrypt(key_aad.as_bytes(), enc_key).await?;

            let passphrase = match host.encrypted_passphrase.as_deref() {
                Some(enc_pp) => {
                    let pp_aad = format!("host:{}:passphrase", host.id);
                    Some(vault.decrypt(pp_aad.as_bytes(), enc_pp).await?)
                }
                None => None,
            };

            let key_pair = decode_secret_key(
                private_key_pem.as_str(),
                passphrase.as_ref().map(|p| p.as_str()),
            )
            .map_err(|e| AppError::BadRequest(format!("Failed to decode SSH private key: {e}")))?;

            let rsa_hash = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| AppError::Ssh(format!("Failed negotiating RSA hash: {e}")))?
                .flatten();

            let auth_res = handle
                .authenticate_publickey(
                    &host.username,
                    PrivateKeyWithHashAlg::new(Arc::new(key_pair), rsa_hash),
                )
                .await
                .map_err(|e| AppError::Ssh(format!("Public key authentication error: {e}")))?;

            if !auth_res.success() {
                return Err(AppError::Ssh(format!(
                    "Public key authentication rejected for {}@{}:{}",
                    host.username, host.hostname, host.port
                )));
            }
            Ok(())
        }
    }
}

struct ProbeKeyHandler {
    presented: Arc<Mutex<Option<(String, String)>>>,
}

impl client::Handler for ProbeKeyHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let key = server_public_key.public_key();
        let algo = key.algorithm().as_str().to_owned();
        let fp = key.fingerprint(russh::keys::HashAlg::Sha256).to_string();
        if let Ok(mut guard) = self.presented.lock() {
            *guard = Some((algo, fp));
        }
        // Abort immediately after capturing the host key; never send credentials.
        Ok(false)
    }
}

/// Probe an SSH host's presented public key `(algorithm, SHA256:...)` without authenticating.
pub(crate) async fn probe_host_key(hostname: &str, port: u16) -> AppResult<(String, String)> {
    let presented = Arc::new(Mutex::new(None));
    let handler = ProbeKeyHandler {
        presented: presented.clone(),
    };
    let addr = if hostname.contains(':') && !hostname.starts_with('[') {
        format!("[{hostname}]:{port}")
    } else {
        format!("{hostname}:{port}")
    };
    let config = default_client_config();
    let connect_fut = async {
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| AppError::Ssh(format!("TCP connect to {addr} failed: {e}")))?;
        let _ = client::connect_stream(config, stream, handler).await;
        Ok::<_, AppError>(())
    };
    timeout(Duration::from_secs(5), connect_fut)
        .await
        .map_err(|_| AppError::Ssh(format!("SSH host key probe timed out for {addr}")))??;
    let found = presented
        .lock()
        .ok()
        .and_then(|mut g| g.take())
        .ok_or_else(|| AppError::Ssh(format!("SSH server {addr} did not present a host key")))?;
    Ok(found)
}
