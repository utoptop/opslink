//! Authenticated snapshot stream. Every frame binds a random file id, its index and length.
//! An authenticated zero-length final frame detects truncation, including at frame boundaries.
use crate::{
    error::{AppError, AppResult},
    security::identity::env,
    state::AppState,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::Rng;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};
use zeroize::Zeroizing;
const FRAME: usize = 256 * 1024;
fn fail() -> AppError {
    AppError::Internal("Snapshot I/O or integrity check failed".into())
}
pub fn key() -> AppResult<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0; 32]);
    hex::decode_to_slice(env("OPSLINK_BACKUP_KEY").unwrap_or_default(), &mut *k).map_err(|_| {
        AppError::BadRequest("Set backup.key in opslink.toml (64 hex characters)".into())
    })?;
    Ok(k)
}
fn create(p: &Path) -> AppResult<File> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(p).map_err(|_| fail())
}
fn transfer(mut src: impl Read, mut dst: impl Write, k: &[u8; 32], open: bool) -> AppResult<()> {
    let cipher = Aes256Gcm::new_from_slice(k).map_err(|_| fail())?;
    let mut id = [0u8; 16];
    if open {
        src.read_exact(&mut id).map_err(|_| fail())?
    } else {
        rand::rng().fill_bytes(&mut id);
        dst.write_all(&id).map_err(|_| fail())?
    }
    let mut buf = Zeroizing::new(vec![0u8; FRAME + 16]);
    for i in 0u64.. {
        let mut nonce = [0u8; 12];
        let n = if open {
            let mut len = [0u8; 4];
            src.read_exact(&mut len).map_err(|_| fail())?;
            let n = u32::from_be_bytes(len) as usize;
            if n > FRAME {
                return Err(fail());
            }
            src.read_exact(&mut nonce).map_err(|_| fail())?;
            src.read_exact(&mut buf[..n + 16]).map_err(|_| fail())?;
            n
        } else {
            rand::rng().fill_bytes(&mut nonce);
            let n = src.read(&mut buf[..FRAME]).map_err(|_| fail())?;
            dst.write_all(&(n as u32).to_be_bytes())
                .map_err(|_| fail())?;
            dst.write_all(&nonce).map_err(|_| fail())?;
            n
        };
        let aad = [&id[..], &i.to_be_bytes(), &(n as u32).to_be_bytes()].concat();
        let bytes = Zeroizing::new(
            if open {
                cipher.decrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &buf[..n + 16],
                        aad: &aad,
                    },
                )
            } else {
                cipher.encrypt(
                    &Nonce::from(nonce),
                    Payload {
                        msg: &buf[..n],
                        aad: &aad,
                    },
                )
            }
            .map_err(|_| fail())?,
        );
        dst.write_all(&bytes).map_err(|_| fail())?;
        if n == 0 {
            if open && src.read(&mut buf[..1]).map_err(|_| fail())? != 0 {
                return Err(fail());
            }
            break;
        }
    }
    dst.flush().map_err(|_| fail())
}
fn check(p: &Path) -> AppResult<()> {
    let c = rusqlite::Connection::open_with_flags(p, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    if c.query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))? != "ok"
        || c.prepare("PRAGMA foreign_key_check")?.exists([])?
    {
        return Err(fail());
    }
    Ok(())
}
pub fn restore(src: &Path, out: &Path) -> AppResult<()> {
    let k = key()?;
    let input = File::open(src).map_err(|_| fail())?;
    let file = create(out)?;
    transfer(input, file, &k, true)
        .and_then(|_| check(out))
        .inspect_err(|_| {
            let _ = fs::remove_file(out);
        })
}
pub async fn backup(st: &AppState) -> AppResult<String> {
    let k = key()?;
    let dir = st.config.data_dir.join("backups");
    let db = st.config.db_path();
    let pg = st.db.is_postgres().then(|| st.db.clone());
    tokio::task::spawn_blocking(move || {
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.recursive(true).create(&dir).map_err(|_| fail())?;
        let base = format!(
            "opslink-{}-{}",
            chrono::Utc::now().format("%Y%m%dT%H%M%S"),
            uuid::Uuid::new_v4()
        );
        let plain = dir.join(format!("{base}.tmp"));
        let enc = dir.join(format!("{base}.part"));
        let result = (|| -> AppResult<String> {
            let dest = plain.to_string_lossy().into_owned();
            if let Some(storage) = pg {
                tokio::runtime::Handle::current().block_on(storage.with_conn(move |c| {
                    c.execute("VACUUM INTO ?1", [dest])?;
                    Ok(())
                }))?;
            } else {
                let conn = rusqlite::Connection::open_with_flags(
                    db,
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                conn.execute("VACUUM INTO ?1", [dest])?;
            }
            check(&plain)?;
            let mut f = create(&enc)?;
            transfer(File::open(&plain).map_err(|_| fail())?, &mut f, &k, false)?;
            f.sync_all().map_err(|_| fail())?;
            transfer(
                File::open(&enc).map_err(|_| fail())?,
                std::io::sink(),
                &k,
                true,
            )?;
            fs::rename(&enc, dir.join(format!("{base}.ops"))).map_err(|_| fail())?;
            let mut files = fs::read_dir(&dir)
                .map_err(|_| fail())?
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|f| f.to_str()).is_some_and(|s| {
                        s.starts_with("opslink-") && s.ends_with(".ops") && s.len() == 64
                    })
                })
                .collect::<Vec<_>>();
            files.sort();
            for path in files.iter().rev().skip(7) {
                let _ = fs::remove_file(path);
            }
            Ok(format!(
                "SQLite integrity_check · AES-256-GCM ✓\nbackups/{base}.ops"
            ))
        })();
        let _ = fs::remove_file(plain);
        let _ = fs::remove_file(enc);
        result
    })
    .await
    .map_err(|_| fail())?
}
#[cfg(test)]
mod tests {
    #[test]
    fn frame_integrity() {
        let input = vec![7; 300000];
        let mut enc = vec![];
        let mut out = vec![];
        super::transfer(&input[..], &mut enc, &[8; 32], false).unwrap();
        super::transfer(&enc[..], &mut out, &[8; 32], true).unwrap();
        assert_eq!(input, out);
        enc.pop();
        assert!(super::transfer(&enc[..], std::io::sink(), &[8; 32], true).is_err());
    }
}
