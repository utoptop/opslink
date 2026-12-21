use chrono::Utc;
use russh::keys::{HashAlg, PublicKeyOrCertificate};

use crate::db::Database;
use crate::db::models::KnownHostRecord;
use crate::error::{AppResult, HostKeyMismatchInfo};

#[derive(Debug, Clone)]
pub enum HostKeyVerifyOutcome {
    Trusted {
        algorithm: String,
        fingerprint: String,
        newly_added: bool,
    },
    Mismatch(HostKeyMismatchInfo),
}

pub async fn verify_host_key_tofu(
    db: &Database,
    host_id: &str,
    hostname: &str,
    port: u16,
    server_public_key: &PublicKeyOrCertificate,
) -> AppResult<HostKeyVerifyOutcome> {
    let pub_key = server_public_key.public_key();
    let algorithm = pub_key.algorithm().as_str().to_string();
    let fingerprint = pub_key.fingerprint(HashAlg::Sha256).to_string();
    let now = Utc::now().to_rfc3339();

    match db.get_known_host(hostname.to_string(), port).await? {
        None => {
            db.upsert_known_host(KnownHostRecord {
                hostname: hostname.to_string(),
                port,
                algorithm: algorithm.clone(),
                fingerprint: fingerprint.clone(),
                first_seen_at: now.clone(),
                last_seen_at: now,
            })
            .await?;
            tracing::info!(
                host_id = %host_id,
                hostname = %hostname,
                port = port,
                algorithm = %algorithm,
                fingerprint = %fingerprint,
                "TOFU trusted new SSH host key"
            );
            Ok(HostKeyVerifyOutcome::Trusted {
                algorithm,
                fingerprint,
                newly_added: true,
            })
        }
        Some(existing) if existing.fingerprint == fingerprint => {
            let _ = db
                .touch_known_host(hostname.to_string(), port, now)
                .await;
            Ok(HostKeyVerifyOutcome::Trusted {
                algorithm,
                fingerprint,
                newly_added: false,
            })
        }
        Some(existing) => {
            tracing::warn!(
                host_id = %host_id,
                hostname = %hostname,
                port = port,
                expected = %existing.fingerprint,
                presented = %fingerprint,
                "SSH host key mismatch detected; blocking connection"
            );
            Ok(HostKeyVerifyOutcome::Mismatch(HostKeyMismatchInfo {
                host_id: host_id.to_string(),
                hostname: hostname.to_string(),
                port,
                expected_algorithm: existing.algorithm,
                expected_fingerprint: existing.fingerprint,
                presented_algorithm: algorithm,
                presented_fingerprint: fingerprint,
            }))
        }
    }
}
