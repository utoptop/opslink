//! A project key names one installation. Only its authenticated reference
//! (or an envelope bound to that ciphertext) may pin legacy metadata.
use super::*;
use crate::api::catalog::{GitApp, github_app};
use accounts::mismatch;

impl AppReference {
    pub(super) fn from_account(id: &str) -> AppResult<Self> {
        let mut parts = id.strip_prefix("app-").ok_or_else(mismatch)?.splitn(3, '-');
        let number = |raw: Option<&str>| {
            let raw = raw.ok_or_else(mismatch)?;
            let n = raw.parse::<i64>().map_err(|_| mismatch())?;
            if n <= 0 || n.to_string() != raw {
                return Err(mismatch());
            }
            Ok(n)
        };
        let app_id = number(parts.next())?.to_string();
        let installation = number(parts.next())? as u64;
        let suffix = parts.next().ok_or_else(mismatch)?;
        if suffix.is_empty()
            || !suffix
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        {
            return Err(mismatch());
        }
        Ok(Self {
            app_id,
            installation,
        })
    }
}

/// Call with identifiers from an authenticated credential, never user input.
/// v28 backfilled only auth_kind. Partially populated rows are not legacy.
pub(crate) fn check_app_reference(
    c: &Connection,
    id: &str,
    app_id: &str,
    installation: u64,
) -> AppResult<()> {
    let expected = AppReference::from_account(id)?;
    if expected.app_id != app_id || expected.installation != installation {
        return Err(mismatch());
    }
    let pair: Option<(Option<String>,Option<i64>)> = c.query_row(
        "SELECT m.app_id,m.installation_id FROM github_account_meta m JOIN project_keys p ON p.id=m.account_id
         WHERE p.kind='github' AND p.id=? AND m.auth_kind='github_app'",
        [id], |r| Ok((r.get(0)?,r.get(1)?)),
    ).optional()?;
    match pair {
        Some((Some(app), Some(install))) if app == app_id && install == installation as i64 => {
            Ok(())
        }
        Some((None, None)) => {
            let pinned = c.execute(
                "UPDATE github_account_meta SET app_id=?,installation_id=?,updated_at=unixepoch()
                 WHERE account_id=? AND auth_kind='github_app' AND app_id IS NULL AND installation_id IS NULL
                 AND NOT EXISTS (SELECT 1 FROM github_account_meta WHERE app_id=? AND installation_id=?)",
                params![app_id,installation,id,app_id,installation],
            )?;
            if pinned != 1 {
                return Err(mismatch());
            }
            Ok(())
        }
        _ => Err(mismatch()),
    }
}

async fn check_snapshot(
    st: &AppState,
    id: &str,
    ciphertext: &str,
    reference: &AppReference,
    version: i64,
    active: bool,
) -> AppResult<i64> {
    let (id, cipher, app, installation) = (
        id.to_owned(),
        ciphertext.to_owned(),
        reference.app_id.clone(),
        reference.installation,
    );
    st.db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        if active { require_active_account(&tx,&id)?; }
        let generation = tx.query_row(
            "SELECT m.verify_generation FROM project_keys p JOIN github_account_meta m ON m.account_id=p.id
             WHERE p.kind='github' AND p.id=? AND p.ciphertext=? AND p.version=?",
            params![id,cipher,version],|r| r.get::<_,i64>(0),
        ).optional()?.ok_or_else(stale)?;
        check_app_reference(&tx,&id,&app,installation)?;
        tx.commit()?;
        Ok(generation)
    }).await
}

pub(super) async fn open(
    st: &AppState,
    id: &str,
    plaintext: &str,
    ciphertext: &str,
    version: i64,
    active: bool,
) -> AppResult<(AppReference, GitApp, String)> {
    let reference: AppReference = serde_json::from_str(plaintext).map_err(|_| mismatch())?;
    check_snapshot(st, id, ciphertext, &reference, version, active).await?;
    let fingerprint = github_app_fingerprint(st, id).await?;
    let app = github_app(st, &reference.app_id).await?;
    if app.app_id != reference.app_id {
        return Err(mismatch());
    }
    if fingerprint != github_app_fingerprint(st, id).await? {
        return Err(stale());
    }
    Ok((reference, app, fingerprint))
}

/// The project downloader deliberately mints a contents-only token. The
/// operations gateway must request an installation token of its own.
pub(super) async fn panel_token(
    st: &AppState,
    id: &str,
    version: i64,
    operation: (&str, bool),
) -> AppResult<Zeroizing<String>> {
    let account = id.to_owned();
    let cipher =
        st.db
            .with_conn(move |c| {
                require_active_account(c, &account)?;
                c.query_row(
            "SELECT ciphertext FROM project_keys WHERE kind='github' AND id=? AND version=?",
            params![account,version],|r|r.get::<_,String>(0),
        ).optional()?.ok_or_else(stale)
            })
            .await?;
    let plain = st.vault.decrypt(key_aad(id).as_bytes(), &cipher).await?;
    unlocked_token(st, id, &plain, &cipher, version, Some(operation)).await
}

pub(super) async fn unlocked_token(
    st: &AppState,
    id: &str,
    plain: &str,
    cipher: &str,
    version: i64,
    operation: Option<(&str, bool)>,
) -> AppResult<Zeroizing<String>> {
    let (reference, app, fingerprint) = open(st, id, plain, cipher, version, true).await?;
    issue(
        st,
        id,
        cipher,
        version,
        &reference,
        &fingerprint,
        &app.client_id,
        &app.private_key,
        operation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn issue(
    st: &AppState,
    id: &str,
    cipher: &str,
    version: i64,
    reference: &AppReference,
    fingerprint: &str,
    client_id: &str,
    private_key: &str,
    operation: Option<(&str, bool)>,
) -> AppResult<Zeroizing<String>> {
    let generation = check_snapshot(st, id, cipher, reference, version, true).await?;
    if fingerprint != github_app_fingerprint(st, id).await? {
        return Err(stale());
    }
    let minted =
        mint_app_installation_token(client_id, private_key, reference.installation).await?;
    if fingerprint != github_app_fingerprint(st, id).await? {
        return Err(stale());
    }

    // Refresh only observations. Never modify local policy, pin a different
    // installation, or revive a credential revoked during the network call.
    let permissions = minted.permissions.to_string();
    let scopes = serde_json::to_string(&permission_scopes(&minted.permissions))?;
    let (account, encrypted, app, installation) = (
        id.to_owned(),
        cipher.to_owned(),
        reference.app_id.clone(),
        reference.installation,
    );
    let selection = minted.repository_selection;
    let expires = minted.expires_at;
    st.db.with_conn(move |c| {
        let tx = c.unchecked_transaction()?;
        require_active_account(&tx,&account)?;
        if tx.execute(
            "UPDATE github_account_meta SET permissions_json=?,scopes_json=?,installation_token_expires_at=?,
             repository_selection=COALESCE(NULLIF(?,''),repository_selection),updated_at=unixepoch()
             WHERE account_id=? AND auth_kind='github_app' AND app_id=? AND installation_id=? AND verify_generation=?
               AND disabled_at IS NULL AND EXISTS (SELECT 1 FROM project_keys p WHERE p.id=account_id
               AND p.kind='github' AND p.version=? AND p.ciphertext=?)",
            params![permissions,scopes,expires,selection,account,app,installation,generation,version,encrypted],
        )? != 1 { return Err(stale()); }
        // Commit any trigger-driven grant revocation even though this request
        // must not continue using the new authority.
        let unchanged = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM project_keys p JOIN github_account_meta m ON m.account_id=p.id
             WHERE p.id=? AND p.version=? AND m.verify_generation=? AND m.disabled_at IS NULL)",
            params![account,version,generation],|r|r.get::<_,bool>(0),
        )?;
        tx.commit()?;
        if !unchanged { return Err(stale()); }
        Ok(())
    }).await?;
    if let Some((name, write)) = operation
        && !allows(&minted.permissions, name, write)
    {
        return Err(AppError::Structured {
            status: StatusCode::FORBIDDEN,
            code: "GITHUB_APP_PERMISSION".into(),
            message: "This GitHub App installation lacks the permission required for the operation"
                .into(),
            details: json!({"operation":name}),
        });
    }
    Ok(minted.token)
}

// Use the installation's actual permissions, not the App manifest. GitHub
// still enforces repository selection and any additional endpoint conditions.
pub(super) fn allows(permissions: &Value, name: &str, write: bool) -> bool {
    let permitted = |key: &str| match permissions[key].as_str() {
        Some("admin" | "write") => true,
        Some("read") => !write,
        _ => false,
    };
    let family = name.split('.').next().unwrap_or_default();
    match name {
        "orgs.list" => false,
        "repos.create" | "orgs.create_repo" => {
            permitted("administration") || permitted("repository_creation")
        }
        "repos.list" | "repos.get" | "collaborators.list" | "collaborators.permission" => {
            permitted("metadata")
        }
        "issues.create" => permitted("issues"),
        "pulls.merge" => {
            permitted("contents")
                && matches!(
                    permissions["checks"].as_str(),
                    Some("read" | "write" | "admin")
                )
        }
        _ => match family {
            "branches" | "tags" | "contents" | "code" | "commits" | "compare" | "releases"
            | "assets" => permitted("contents"),
            "issues" | "comments" | "milestones" | "labels" => {
                permitted("issues") || permitted("pull_requests")
            }
            "pulls" | "reviews" => permitted("pull_requests"),
            "checks" | "packages" => permitted(family),
            "workflows" | "runs" | "jobs" | "artifacts" => permitted("actions"),
            "members" | "teams" => permitted("members"),
            "orgs" | "repos" | "collaborators" => permitted("administration"),
            "hooks" => permitted("repository_hooks"),
            "dependabot" => permitted("dependabot_alerts"),
            "scanning" => permitted("code_scanning_alerts"),
            "secrets" => permitted("secret_scanning_alerts"),
            _ => false,
        },
    }
}
