//! Separate key for MFA seeds and restricted collector keys. Never contains the vault password.
use crate::{
    error::{AppError, AppResult},
    security::vault::VaultManager,
    state::AppState,
};
use rand::Rng;
use std::{fs::OpenOptions, io::Write};
use zeroize::Zeroizing;

impl AppState {
    pub(crate) async fn service_key(&self) -> AppResult<&VaultManager> {
        self.service
            .get_or_try_init(|| async {
                let path = self.config.data_dir.join("service.key");
                let mut key = Zeroizing::new([0u8; 32]);
                let err = |_: std::io::Error| {
                    AppError::Internal("Cannot load or initialize service.key".into())
                };
                if path.exists() {
                    let bytes = Zeroizing::new(std::fs::read(path).map_err(err)?);
                    if bytes.len() != 32 {
                        return Err(AppError::Internal("Invalid service.key".into()));
                    }
                    key.copy_from_slice(&bytes);
                } else {
                    let existing=self.db.with_conn(|c|Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM collectors) OR EXISTS(SELECT 1 FROM users WHERE otp IS NOT NULL)",[],|r|r.get::<_,bool>(0))?)).await?;
                    if existing{return Err(AppError::Internal("Missing service.key. Restore the matching service key".into()))}
                    let mut opts = OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut file = opts.open(path).map_err(err)?;
                    rand::rng().fill_bytes(&mut *key);
                    file.write_all(&*key).map_err(err)?;
                    file.sync_all().map_err(err)?;
                }
                Ok(VaultManager::service(key))
            })
            .await
    }
}
