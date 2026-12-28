//! Tenant boundaries are evaluated from one connection, including within the
//! transaction that claims a job. No role information is cached in a cookie.
use super::*;
use std::collections::BTreeSet;
mod changes;
mod sessions;
#[cfg(test)]
mod tests;
mod views;

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/iam", get(views::index))
        .route("/iam/sessions", get(sessions::index).post(sessions::revoke))
        .route("/iam/organizations", post(changes::create))
        .route(
            "/iam/organizations/{org}",
            get(views::detail).post(changes::update),
        )
        .route("/iam/organizations/{org}/effective", get(views::effective))
        .route("/iam/organizations/{org}/audit", get(views::audit_page))
        .route("/iam/join", post(changes::join))
        .layer(DefaultBodyLimit::max(65536))
}

pub(in crate::api) fn managed(c: &Connection, w: &str) -> AppResult<bool> {
    if w == "personal" {
        return Ok(false);
    }
    c.query_row(
        "SELECT o.legacy=0 FROM iam_spaces s JOIN iam_orgs o ON o.id=s.org WHERE s.ws=?",
        [w],
        |r| r.get(0),
    )
    .optional()?
    .ok_or_else(denied)
}

pub(super) fn principal(c: &Connection, username: &str) -> AppResult<String> {
    c.query_row("SELECT p.id FROM iam_users p JOIN users u USING(username) WHERE p.username=? AND u.disabled=0",
        [username],|r|r.get(0)).optional()?.ok_or_else(denied)
}
fn actor_id(c: &Connection, a: &Actor) -> AppResult<String> {
    let session = a.session.as_ref().ok_or_else(denied)?;
    c.query_row(
        "SELECT p.id FROM iam_users p JOIN users u USING(username)
        JOIN identities i USING(username) JOIN sessions s ON i.token=s.token_hash
        WHERE i.token=? AND p.username=? AND u.disabled=0 AND unixepoch(s.expires_at)>unixepoch()",
        params![session.token_hash, a.name],
        |r| r.get(0),
    )
    .optional()?
    .ok_or_else(denied)
}

fn role_caps(c: &Connection, org: &str, role: &str) -> AppResult<Vec<String>> {
    if ROLES.contains(&role) {
        return permissions(c, "", role);
    }
    let raw: String = c
        .query_row(
            "SELECT permissions FROM iam_roles WHERE org=? AND name=?",
            params![org, role],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(denied)?;
    list(&raw)
}

struct Membership {
    role: String,
    denies: Vec<String>,
}
fn membership(c: &Connection, org: &str, id: &str) -> AppResult<Membership> {
    let (role, raw) = c
        .query_row(
            "SELECT m.role,m.denies FROM iam_members m JOIN iam_users p ON m.user_id=p.id
        JOIN users u USING(username) WHERE m.org=? AND m.user_id=? AND m.disabled=0 AND u.disabled=0
        AND (m.expires_at IS NULL OR m.expires_at>unixepoch())",
            params![org, id],
            |r| Ok((r.get(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?
        .ok_or_else(denied)?;
    Ok(Membership {
        role,
        denies: list(&raw)?,
    })
}
impl Membership {
    fn manager(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "admin")
            && !self.denies.iter().any(|p| p == "team.manage")
    }
}

fn note(
    c: &Connection,
    org: &str,
    actor: &str,
    op: &str,
    subject: &str,
    outcome: &str,
    trace: &str,
) -> AppResult<()> {
    c.execute("INSERT INTO iam_events(org,actor_id,operation,subject,outcome,trace_id) VALUES(?,?,?,?,?,?)",
        params![org,actor,op,subject,outcome,trace])?;
    Ok(())
}

pub(super) fn attach(c: &Connection, ws: &str, org: &str, a: &Actor) -> AppResult<()> {
    let actor = actor_id(c, a)?;
    let m = membership(c, org, &actor)?;
    if m.role != "owner" {
        return Err(denied());
    }
    if c.execute(
        "UPDATE iam_spaces SET org=? WHERE ws=? AND org=?",
        params![org, ws, format!("legacy-{ws}")],
    )? != 1
    {
        return Err(conflict());
    }
    c.execute(
        "DELETE FROM iam_orgs WHERE id=? AND legacy=1",
        [format!("legacy-{ws}")],
    )?;
    c.execute(
        "UPDATE ws_spaces SET organization=(SELECT name FROM iam_orgs WHERE id=?) WHERE id=?",
        params![org, ws],
    )?;
    let rev = c.query_row("SELECT revision FROM iam_orgs WHERE id=?", [org], |r| {
        r.get::<_, i64>(0)
    })?;
    changes::change_revision(c, org, rev)?;
    note(c, org, &actor, "space.create", ws, "success", &uid())
}

// Managed workspaces never create identities. Invites target an existing,
// currently enabled member and are checked again when redeemed.
pub(super) fn bindable(c: &Connection, ws: &str, username: &str, role: &str) -> AppResult<()> {
    if !managed(c, ws)? {
        return Ok(());
    }
    let org: String = c.query_row("SELECT org FROM iam_spaces WHERE ws=?", [ws], |r| r.get(0))?;
    let id = principal(c, username)?;
    let m = membership(c, &org, &id)?;
    if matches!(role, "admin" | "owner") && !m.manager() {
        return Err(denied());
    }
    Ok(())
}
pub(super) fn block(c: &Connection, ws: &str, username: &str, blocked: bool) -> AppResult<()> {
    if !managed(c, ws)? {
        return Ok(());
    }
    let id: String = c
        .query_row(
            "SELECT id FROM iam_users WHERE username=?",
            [username],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(denied)?;
    if blocked {
        c.execute(
            "INSERT OR IGNORE INTO iam_blocks(ws,user_id) VALUES(?,?)",
            params![ws, id],
        )?;
    } else {
        c.execute(
            "DELETE FROM iam_blocks WHERE ws=? AND user_id=?",
            params![ws, id],
        )?;
    }
    Ok(())
}
pub(super) fn service_caps(c: &Connection, w: &str, perms: &mut Vec<String>) -> AppResult<()> {
    if !managed(c, w)? {
        return Ok(());
    }
    let (_, blocked) = space_limits(c, w, true)?;
    perms.retain(|p| !blocked.contains(p));
    Ok(())
}
fn space_limits(
    c: &Connection,
    w: &str,
    enforce_pause: bool,
) -> AppResult<(String, BTreeSet<String>)> {
    let (org, paused, raw) = c.query_row(
        "SELECT org,paused,denies FROM iam_spaces WHERE ws=?",
        [w],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, bool>(1)?,
                r.get::<_, String>(2)?,
            ))
        },
    )?;
    let mut denies: BTreeSet<_> = list(&raw)?.into_iter().collect();
    if paused && enforce_pause {
        denies.extend(
            ALL.iter()
                .filter(|p| !p.ends_with(".read"))
                .map(|p| p.to_string()),
        );
    }
    Ok((org, denies))
}

pub(super) struct Decision {
    pub access: Access,
    pub sources: Vec<Value>,
    pub denied: BTreeSet<String>,
}
// Team grants are additive only within the member ceiling and direct group
// restriction. A disabled direct membership is a veto, never a team fallback.
pub(super) fn evaluate(c: &Connection, w: &str, user: &str) -> AppResult<Decision> {
    evaluate_with(c, w, user, true)
}
fn evaluate_with(c: &Connection, w: &str, user: &str, enforce_pause: bool) -> AppResult<Decision> {
    let id = principal(c, user)?;
    let (org, mut denies) = space_limits(c, w, enforce_pause)?;
    let m = membership(c, &org, &id)?;
    if c.prepare_cached("SELECT 1 FROM iam_blocks WHERE ws=? AND user_id=?")?
        .exists(params![w, id])?
    {
        return Err(denied());
    }
    let ceiling = role_caps(c, &org, &m.role)?;
    let mut sources = vec![
        json!({"name":format!("organization/{}",m.role),"permissions":ceiling,"denies":m.denies}),
        json!({"name":"workspace","permissions":[],"denies":denies}),
    ];
    denies.extend(m.denies);
    let direct = c
        .query_row(
            "SELECT role,group_ids,disabled FROM ws_members WHERE ws=? AND username=?",
            params![w, user],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    let mut granted = BTreeSet::<String>::new();
    let (role, groups) = if let Some((role, raw, disabled)) = direct {
        if disabled {
            return Err(denied());
        }
        let caps = permissions(c, w, &role)?;
        sources.push(json!({"name":format!("direct/{role}"),"permissions":caps,"denies":[]}));
        granted.extend(caps);
        (role, list(&raw)?)
    } else {
        ("team".to_owned(), Vec::new())
    };
    let mut q = c.prepare_cached(
        "SELECT t.name,b.role,t.denies FROM iam_team_members tm
        JOIN iam_teams t ON t.org=tm.org AND t.id=tm.team_id
        JOIN iam_team_spaces b ON b.org=t.org AND b.team_id=t.id
        WHERE b.org=? AND b.ws=? AND tm.user_id=? ORDER BY t.id",
    )?;
    let teams = q.query_map(params![org, w, id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in teams {
        let (name, r, negative) = row?;
        let caps = permissions(c, w, &r)?;
        let no = list(&negative)?;
        sources.push(json!({"name":format!("team/{name}/{r}"),"permissions":caps,"denies":no}));
        granted.extend(caps);
        denies.extend(no);
    }
    if sources.len() == 2 {
        return Err(denied());
    }
    for p in &granted {
        if !ceiling.contains(p) {
            denies.insert(p.clone());
        }
    }
    let permissions = granted
        .difference(&denies)
        .filter(|p| ALL.contains(&p.as_str()))
        .cloned()
        .collect();
    Ok(Decision {
        access: Access {
            role,
            groups,
            permissions,
            hosts: vec![],
        },
        sources,
        denied: denies,
    })
}

pub(in crate::api) fn iam_check(
    c: &Connection,
    ws: &str,
    username: &str,
    permission: &str,
    host_id: Option<&str>,
) -> AppResult<()> {
    if ws.is_empty() || ws == "personal" || !managed(c, ws)? {
        return Ok(());
    }
    let rights = evaluate(c, ws, username)?.access;
    if !rights.permits(permission) || (permission.ends_with(".manage") && !rights.groups.is_empty())
    {
        return Err(denied());
    }
    if let Some(host) = host_id {
        let g: String = c
            .query_row(
                "SELECT group_id FROM ws_resources WHERE ws=? AND kind='host' AND external_id=?",
                params![ws, host],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(denied)?;
        if !rights.resource(&g, "host", host) {
            return Err(denied());
        }
    }
    Ok(())
}

pub(crate) fn deactivate(c: &Connection, name: &str, by: &str) -> AppResult<()> {
    let Some(id) = c
        .query_row("SELECT id FROM iam_users WHERE username=?", [name], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    else {
        return Ok(());
    };
    let orgs = c
        .prepare("SELECT org FROM iam_members WHERE user_id=?")?
        .query_map([&id], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for org in orgs {
        c.execute("UPDATE iam_orgs SET revision=revision+1 WHERE id=?", [&org])?;
        c.execute(
            "UPDATE iam_approvals SET status='cancelled' WHERE org=? AND status='pending'",
            [&org],
        )?;
        note(
            c,
            &org,
            &principal(c, by)?,
            "principal.deactivate",
            &id,
            "success",
            &uid(),
        )?;
    }
    c.execute(
        "DELETE FROM iam_invites WHERE issuer=? OR user_id=?",
        params![id, id],
    )?;
    c.execute(
        "DELETE FROM ws_invites WHERE issuer=? OR username=?",
        params![name, name],
    )?;
    c.execute("UPDATE iam_members SET disabled=1 WHERE user_id=?", [&id])?;
    c.execute("DELETE FROM iam_team_members WHERE user_id=?", [&id])?;
    c.execute("UPDATE ws_members SET disabled=1 WHERE username=? AND ws IN(SELECT s.ws FROM iam_spaces s JOIN iam_orgs o ON o.id=s.org WHERE o.legacy=0)",[name])?;
    c.execute("DELETE FROM ws_reviews WHERE username=?", [name])?;
    c.execute("UPDATE ws_plans SET status='cancelled',finished=unixepoch() WHERE actor=? AND status IN('pending_approval','queued')",[name])?;
    Ok(())
}

pub(super) fn propose_member(
    c: &Connection,
    w: &str,
    a: &Actor,
    kind: String,
    username: String,
    role: Option<String>,
    group_ids: Vec<String>,
) -> AppResult<Value> {
    let actor = actor_id(c, a)?;
    let (org, rev) = c.query_row(
        "SELECT s.org,o.revision FROM iam_spaces s JOIN iam_orgs o ON o.id=s.org WHERE s.ws=?",
        [w],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )?;
    changes::update_tx(
        c,
        &org,
        rev,
        &actor,
        &a.name,
        changes::Change::WorkspaceMember {
            workspace_id: w.to_owned(),
            kind,
            username,
            role,
            group_ids,
        },
    )
}

pub(super) fn member_joined(c: &Connection, w: &str, a: &Actor) -> AppResult<()> {
    if !managed(c, w)? {
        return Ok(());
    }
    let actor = actor_id(c, a)?;
    let (org, rev) = c.query_row(
        "SELECT s.org,o.revision FROM iam_spaces s JOIN iam_orgs o ON o.id=s.org WHERE s.ws=?",
        [w],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
    )?;
    changes::change_revision(c, &org, rev)?;
    changes::invalidate(c, w)?;
    note(c, &org, &actor, "workspace.join", w, "success", &uid())
}

// A write freeze limits the service at dispatch, independently of the
// issuer's continuing right to delegate. It must not break read-only calls.
pub(in crate::api) fn check_issuer(
    c: &Connection,
    ws: &str,
    user: &str,
    perms: &[String],
) -> AppResult<()> {
    if !managed(c, ws)? {
        return Ok(());
    }
    let rights = evaluate_with(c, ws, user, false)?.access;
    let mut effective = perms.to_vec();
    service_caps(c, ws, &mut effective)?;
    if !rights.groups.is_empty()
        || !rights.permits("keys.manage")
        || !effective.iter().all(|p| rights.permits(p))
    {
        return Err(denied());
    }
    Ok(())
}

pub(super) fn verify_manager_session(c: &Connection, a: &Actor) -> AppResult<()> {
    let session = a.session.as_ref().ok_or_else(denied)?;
    if session.identity.username != a.name {
        return Err(denied());
    }
    if session.identity.role == "admin" {
        crate::api::control::verify_session(
            c,
            &crate::security::auth::UnlockedAuth {
                session: session.clone(),
            },
        )?;
    } else {
        actor_id(c, a)?;
    }
    Ok(())
}
