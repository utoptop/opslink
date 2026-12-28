use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewOrg {
    name: String,
}

pub(super) async fn create(State(st): State<AppState>, a: Actor, Json(req): Json<NewOrg>) -> Reply {
    platform(&st, &a).await?;
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_manager_session(&tx, &a)?;
            let user = actor_id(&tx, &a)?;
            let org = uid();
            tx.execute(
                "INSERT INTO iam_orgs(id,name) VALUES(?,?)",
                params![org, text(&req.name, 96)?],
            )?;
            tx.execute(
                "INSERT INTO iam_members(org,user_id,role) VALUES(?,?,'owner')",
                params![org, user],
            )?;
            note(
                &tx,
                &org,
                &user,
                "organization.create",
                &org,
                "success",
                &uid(),
            )?;
            tx.commit()?;
            Ok(Json(json!({"id":org,"revision":1})))
        })
        .await
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "action", deny_unknown_fields)]
pub(super) enum Change {
    #[serde(rename = "adopt")]
    Adopt,
    #[serde(rename = "member.invite")]
    Invite { username: String, role: String },
    #[serde(rename = "member.set")]
    Member {
        username: String,
        role: String,
        disabled: bool,
        denies: Vec<String>,
        expires_at: Option<i64>,
    },
    #[serde(rename = "member.remove")]
    Remove { username: String },
    #[serde(rename = "owner.transfer")]
    Transfer { username: String },
    #[serde(rename = "team.set")]
    Team {
        team_id: Option<String>,
        name: String,
        user_ids: Vec<String>,
        denies: Vec<String>,
    },
    #[serde(rename = "team.remove")]
    DeleteTeam { team_id: String },
    #[serde(rename = "role.create")]
    Role {
        name: String,
        permissions: Vec<String>,
    },
    #[serde(rename = "team.bind")]
    Bind {
        workspace_id: String,
        team_id: String,
        role: String,
    },
    #[serde(rename = "team.unbind")]
    Unbind {
        workspace_id: String,
        team_id: String,
    },
    #[serde(rename = "space.policy")]
    Policy {
        workspace_id: String,
        paused: bool,
        denies: Vec<String>,
    },
    #[serde(rename = "workspace.member")]
    WorkspaceMember {
        workspace_id: String,
        kind: String,
        username: String,
        role: Option<String>,
        group_ids: Vec<String>,
    },
    #[serde(rename = "review")]
    Review { id: String, approve: bool },
}
fn validate_caps(values: &[String]) -> AppResult<()> {
    if values.len() > ALL.len()
        || values.iter().collect::<BTreeSet<_>>().len() != values.len()
        || values.iter().any(|v| !ALL.contains(&v.as_str()))
    {
        return Err(bad("Unknown or duplicate permission"));
    }
    Ok(())
}
fn spaces(c: &Connection, org: &str) -> AppResult<Vec<String>> {
    Ok(c.prepare("SELECT ws FROM iam_spaces WHERE org=?")?
        .query_map([org], |r| r.get(0))?
        .collect::<Result<Vec<String>, _>>()?)
}
pub(super) fn invalidate(c: &Connection, w: &str) -> AppResult<()> {
    // A stale approval cannot become usable by relaxing policy again.
    c.execute("UPDATE ws_spaces SET revision=revision+1 WHERE id=?", [w])?;
    c.execute(
        "UPDATE ws_plans SET status='cancelled',finished=unixepoch()
        WHERE ws=? AND status IN('pending_approval','queued')",
        [w],
    )?;
    c.execute(
        "UPDATE github_plans SET status='cancelled',payload='',finished_at=unixepoch()
        WHERE status='pending' AND actor IN(
          SELECT key_kind||':'||key_id FROM access_key_profiles WHERE workspace_id=?
          UNION SELECT 'workspace:'||id FROM ws_keys WHERE ws=?)",
        params![w, w],
    )?;
    c.execute("UPDATE iam_key_tools SET policy_revision=policy_revision+1 WHERE key_kind='client'
        AND key_id IN(SELECT key_id FROM access_key_profiles WHERE key_kind='client' AND workspace_id=?)",[w])?;
    Ok(())
}

pub(super) fn change_revision(c: &Connection, org: &str, rev: i64) -> AppResult<()> {
    if c.execute(
        "UPDATE iam_orgs SET revision=revision+1 WHERE id=? AND revision=?",
        params![org, rev],
    )? != 1
    {
        return Err(conflict());
    }
    c.execute(
        "UPDATE iam_approvals SET status='cancelled' WHERE org=? AND status='pending'",
        [org],
    )?;
    Ok(())
}
fn actor_role(c: &Connection, org: &str, user: &str) -> AppResult<Membership> {
    let m = membership(c, org, user)?;
    if !m.manager() || !m.denies.is_empty() {
        return Err(denied());
    }
    Ok(m)
}

fn adopt(c: &Connection, org: &str, user: &str) -> AppResult<()> {
    let ws = spaces(c, org)?;
    if ws.len() != 1 {
        return Err(conflict());
    }
    let w = &ws[0];
    if !c.prepare_cached("SELECT 1 FROM ws_members m JOIN iam_users u USING(username) JOIN iam_spaces s ON s.ws=m.ws
        JOIN iam_orgs o ON o.id=s.org WHERE m.ws=? AND u.id=? AND o.legacy=1 AND m.role='owner' AND m.disabled=0 AND m.group_ids='[]'")?
        .exists(params![w,user])?{return Err(denied())}
    // Preserve custom definitions in both planes. A historical custom name
    // matching a new built-in is given its own immutable ceiling.
    let rows = c
        .prepare("SELECT name,permissions FROM ws_roles WHERE ws=?")?
        .query_map([w], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (name, p) in rows {
        let role = if ROLES.contains(&name.as_str()) {
            format!("imported/{name}")
        } else {
            name
        };
        validate_caps(&list(&p)?)?;
        c.execute("INSERT INTO iam_roles VALUES(?,?,?)", params![org, role, p])?;
    }
    c.execute("INSERT INTO iam_members(org,user_id,role,disabled)
        SELECT ?1,u.id,CASE WHEN m.role='developer' AND EXISTS(SELECT 1 FROM ws_roles r WHERE r.ws=m.ws AND r.name=m.role)
            THEN 'imported/developer' ELSE m.role END,m.disabled
        FROM ws_members m JOIN iam_users u USING(username) WHERE m.ws=?2",params![org,w])?;
    c.execute("UPDATE iam_orgs SET legacy=0 WHERE id=?", [org])?;
    c.execute("DELETE FROM ws_invites WHERE ws=?", [w])?;
    invalidate(c, w)
}

impl Change {
    fn subject(&self, c: &Connection, org: &str) -> AppResult<Option<String>> {
        match self {
            Self::WorkspaceMember {
                workspace_id,
                username,
                ..
            } => c
                .query_row(
                    "SELECT u.id FROM iam_users u JOIN iam_members m ON m.user_id=u.id
                    JOIN iam_spaces s ON s.org=m.org WHERE s.ws=? AND s.org=? AND u.username=?",
                    params![workspace_id, org, username],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .map(Some)
                .ok_or_else(denied),
            Self::Member { username, .. }
            | Self::Invite { username, .. }
            | Self::Transfer { username }
            | Self::Remove { username } => {
                let row = c
                    .query_row(
                        "SELECT id FROM iam_users WHERE username=?",
                        [username],
                        |r| r.get::<_, String>(0),
                    )
                    .optional()?
                    .ok_or_else(denied)?;
                Ok(Some(row))
            }
            Self::Bind { workspace_id, .. }
            | Self::Unbind { workspace_id, .. }
            | Self::Policy { workspace_id, .. } => {
                if !c
                    .prepare_cached("SELECT 1 FROM iam_spaces WHERE org=? AND ws=?")?
                    .exists(params![org, workspace_id])?
                {
                    return Err(denied());
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
    fn needs_review(&self, c: &Connection, org: &str, actor: &str) -> AppResult<bool> {
        if matches!(self,Self::WorkspaceMember{kind,..} if matches!(kind.as_str(),"disable"|"remove"))
        {
            return Ok(false);
        }
        if matches!(self, Self::Transfer { .. }) {
            return Ok(true);
        }
        if matches!(
            self,
            Self::Remove { .. } | Self::Member { disabled: true, .. }
        ) {
            return Ok(false);
        }
        if let Self::Policy {
            workspace_id,
            paused: true,
            denies,
        } = self
        {
            let previous: String = c.query_row(
                "SELECT denies FROM iam_spaces WHERE org=? AND ws=?",
                params![org, workspace_id],
                |r| r.get(0),
            )?;
            if list(&previous)?.iter().all(|p| denies.contains(p)) {
                return Ok(false);
            }
        }
        let other=c.prepare_cached("SELECT 1 FROM iam_members m JOIN iam_users u ON m.user_id=u.id JOIN users p USING(username)
            WHERE m.org=? AND m.user_id!=? AND m.disabled=0 AND p.disabled=0 AND m.role IN ('owner','admin')
            AND m.denies='[]' AND (m.expires_at IS NULL OR m.expires_at>unixepoch())")?.exists(params![org,actor])?;
        if !other
            && !matches!(self,Self::Invite{role,..} if role=="admin")
            && c.query_row(
                "SELECT independent_review FROM iam_orgs WHERE id=?",
                [org],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(bad(
                "Invite an independent administrator before modifying access",
            ));
        }
        Ok(other)
    }

    fn apply(
        &self,
        c: &Connection,
        org: &str,
        actor: &str,
        subject: Option<&str>,
        by: &str,
    ) -> AppResult<Value> {
        let manager = actor_role(c, org, actor)?;
        let owner = manager.role == "owner";
        if !manager.denies.is_empty() {
            return Err(denied());
        }
        let mut out = json!({"ok":true});
        let subject = subject.unwrap_or_default();
        if actor == subject {
            return Err(denied());
        }
        let current = c
            .query_row(
                "SELECT role FROM iam_members WHERE org=? AND user_id=?",
                params![org, subject],
                |r| r.get::<_, String>(0),
            )
            .optional()?;
        if current.as_deref() == Some("owner") || (!owner && current.as_deref() == Some("admin")) {
            return Err(denied());
        }
        match self {
            Self::WorkspaceMember {
                workspace_id,
                kind,
                username,
                role,
                group_ids,
            } => {
                let who = Actor {
                    name: by.to_owned(),
                    session: None,
                    proof: None,
                };
                iam_check(c, workspace_id, by, "team.manage", None)?;
                if matches!(kind.as_str(), "remove" | "enable" | "disable")
                    && (role.is_some() || !group_ids.is_empty())
                {
                    return Err(bad("Unexpected membership parameters"));
                }
                let d = accounts::Member {
                    action: kind.clone(),
                    username: username.clone(),
                    role: role.clone(),
                    group_ids: group_ids.clone(),
                };
                out = accounts::apply_member(c, &who, workspace_id, &d)?;
                if kind != "invite" {
                    invalidate_member(c, workspace_id, username)?
                }
            }
            Self::Invite { username, role } => {
                if (current.is_some() && (role != "admin" || current.as_deref() == Some("admin")))
                    || principal(c, username)? != subject
                    || role == "owner"
                    || (role == "admin" && !owner)
                {
                    return Err(denied());
                }
                role_caps(c, org, role)?;
                let raw = token("org");
                c.execute(
                    "DELETE FROM iam_invites WHERE org=? AND user_id=?",
                    params![org, subject],
                )?;
                c.execute(
                    "INSERT INTO iam_invites VALUES(?,?,?,?,?,unixepoch()+86400)",
                    params![hash_session_token(&raw), org, subject, actor, role],
                )?;
                out["token"] = json!(raw);
            }
            Self::Member {
                username,
                role,
                disabled,
                denies,
                expires_at,
            } => {
                if role == "owner"
                    || (role == "admin" && !owner)
                    || expires_at.is_some_and(|t| t <= now() || t > now() + 366 * 86400)
                {
                    return Err(denied());
                }
                if !*disabled {
                    principal(c, username)?;
                }
                if role == "admin"
                    && current.as_deref() != Some("admin")
                    && !c
                        .prepare_cached(
                            "SELECT 1 FROM iam_members WHERE org=? AND role='admin' AND disabled=0",
                        )?
                        .exists([org])?
                {
                    return Err(bad(
                        "Invite the first administrator and have them accept the invitation",
                    ));
                }
                role_caps(c, org, role)?;
                validate_caps(denies)?;
                if *disabled {
                    if current.is_none() {
                        return Err(denied());
                    }
                    c.execute(
                        "UPDATE iam_members SET disabled=1 WHERE org=? AND user_id=?",
                        params![org, subject],
                    )?;
                    revoke(c, org, username, subject, by, false)?;
                    return Ok(out);
                }
                c.execute("INSERT INTO iam_members(org,user_id,role,disabled,denies,expires_at) VALUES(?,?,?,?,?,?)
                    ON CONFLICT(org,user_id) DO UPDATE SET role=excluded.role,disabled=excluded.disabled,
                    denies=excluded.denies,expires_at=excluded.expires_at",params![org,subject,role,disabled,json!(denies).to_string(),expires_at])?;
                if current.is_some() {
                    revoke(c, org, username, subject, by, false)?
                }
                c.execute(
                    "DELETE FROM iam_invites WHERE org=? AND user_id=?",
                    params![org, subject],
                )?;
            }
            Self::Remove { username } => {
                let deleted = c.execute(
                    "DELETE FROM iam_invites WHERE org=? AND user_id=?",
                    params![org, subject],
                )?;
                if current.is_none() && deleted == 0 {
                    return Err(denied());
                }
                if current.is_some() {
                    revoke(c, org, username, subject, by, true)?;
                    c.execute(
                        "DELETE FROM iam_members WHERE org=? AND user_id=?",
                        params![org, subject],
                    )?;
                }
            }
            Self::Transfer { username } => {
                let next = actor_role(c, org, subject)?;
                if !owner || next.role!="admin" || !next.denies.is_empty() || !c.prepare_cached(
                    "SELECT 1 FROM iam_members WHERE org=? AND user_id=? AND expires_at IS NULL")?.exists(params![org,subject])?{
                    return Err(denied())
                }
                c.execute(
                    "UPDATE iam_members SET role='admin' WHERE org=? AND user_id=?",
                    params![org, actor],
                )?;
                c.execute(
                    "UPDATE iam_members SET role='owner' WHERE org=? AND user_id=?",
                    params![org, subject],
                )?;
                revoke(c, org, by, actor, by, false)?;
                for w in spaces(c, org)? {
                    c.execute("UPDATE ws_members SET role='admin' WHERE ws=? AND username=? AND role='owner'",params![w,by])?;
                    c.execute("INSERT INTO ws_members(ws,username,role) VALUES(?,?,'owner')
                        ON CONFLICT(ws,username) DO UPDATE SET role='owner',disabled=0,group_ids='[]'",params![w,username])?;
                    block(c, &w, username, false)?;
                }
            }
            Self::Role { name, permissions } => {
                if ROLES.contains(&name.as_str())
                    || permissions.is_empty()
                    || permissions.iter().any(|p| p.ends_with(".manage"))
                {
                    return Err(denied());
                }
                validate_caps(permissions)?;
                if c.execute(
                    "INSERT OR IGNORE INTO iam_roles VALUES(?,?,?)",
                    params![org, text(name, 64)?, json!(permissions).to_string()],
                )? != 1
                {
                    return Err(conflict());
                }
            }
            Self::Team {
                team_id,
                name,
                user_ids,
                denies,
            } => {
                validate_caps(denies)?;
                text(name, 80)?;
                if user_ids.len() > 500
                    || user_ids.iter().collect::<BTreeSet<_>>().len() != user_ids.len()
                {
                    return Err(bad("Invalid team membership"));
                }
                let id = team_id.clone().unwrap_or_else(uid);
                if team_id.is_some() {
                    if c.execute(
                        "UPDATE iam_teams SET name=?,denies=? WHERE org=? AND id=?",
                        params![name, json!(denies).to_string(), org, id],
                    )? != 1
                    {
                        return Err(denied());
                    }
                    revoke_team(c, org, &id, by, None)?;
                    c.execute(
                        "DELETE FROM iam_team_members WHERE org=? AND team_id=?",
                        params![org, id],
                    )?;
                } else if c.execute(
                    "INSERT OR IGNORE INTO iam_teams VALUES(?,?,?,?)",
                    params![org, id, name, json!(denies).to_string()],
                )? != 1
                {
                    return Err(conflict());
                }
                for user in user_ids {
                    membership(c, org, user)?;
                    c.execute(
                        "INSERT INTO iam_team_members VALUES(?,?,?)",
                        params![org, id, user],
                    )?;
                }
                out["id"] = json!(id);
            }
            Self::DeleteTeam { team_id } => {
                revoke_team(c, org, team_id, by, None)?;
                if c.execute(
                    "DELETE FROM iam_teams WHERE org=? AND id=?",
                    params![org, team_id],
                )? != 1
                {
                    return Err(denied());
                }
            }
            Self::Bind {
                workspace_id: w,
                team_id,
                role,
            } => {
                if matches!(role.as_str(), "admin" | "owner")
                    || permissions(c, w, role)?
                        .iter()
                        .any(|p| p.ends_with(".manage"))
                {
                    return Err(denied());
                }
                if !c
                    .prepare_cached("SELECT 1 FROM iam_teams WHERE org=? AND id=?")?
                    .exists(params![org, team_id])?
                {
                    return Err(denied());
                }
                revoke_team(c, org, team_id, by, Some(w))?;
                c.execute("INSERT INTO iam_team_spaces VALUES(?,?,?,?) ON CONFLICT(org,team_id,ws) DO UPDATE SET role=excluded.role",
                    params![org,team_id,w,role])?;
                invalidate(c, w)?;
            }
            Self::Unbind {
                workspace_id: w,
                team_id,
            } => {
                revoke_team(c, org, team_id, by, Some(w))?;
                if c.execute(
                    "DELETE FROM iam_team_spaces WHERE ws=? AND org=? AND team_id=?",
                    params![w, org, team_id],
                )? != 1
                {
                    return Err(denied());
                }
            }
            Self::Policy {
                workspace_id: w,
                paused,
                denies,
            } => {
                validate_caps(denies)?;
                if !owner && (denies.iter().any(|s| s.ends_with(".manage")) || !*paused) {
                    return Err(denied());
                }
                if c.execute(
                    "UPDATE iam_spaces SET paused=?,denies=? WHERE ws=? AND org=?",
                    params![paused, json!(denies).to_string(), w, org],
                )? != 1
                {
                    return Err(denied());
                }
                invalidate(c, w)?;
            }
            _ => return Err(denied()),
        }
        Ok(out)
    }
}

fn revoke(
    c: &Connection,
    org: &str,
    username: &str,
    id: &str,
    by: &str,
    remove: bool,
) -> AppResult<()> {
    c.execute(
        "DELETE FROM iam_invites WHERE org=? AND (issuer=? OR user_id=?)",
        params![org, id, id],
    )?;
    for w in spaces(c, org)? {
        accounts::revoke_held(c, Some(&w), username, by)?;
        c.execute(
            "UPDATE ws_workflows SET enabled=0 WHERE ws=? AND actor=?",
            params![w, username],
        )?;
        c.execute(
            "DELETE FROM ws_invites WHERE ws=? AND (username=? OR issuer=?)",
            params![w, username, username],
        )?;
        if remove {
            c.execute(
                "DELETE FROM ws_members WHERE ws=? AND username=?",
                params![w, username],
            )?;
        }
        invalidate_member(c, &w, username)?;
    }
    Ok(())
}
fn invalidate_member(c: &Connection, w: &str, user: &str) -> AppResult<()> {
    // Do not revoke an unrelated operator's consent merely because a
    // different member of the same organization lost access.
    c.execute(
        "UPDATE ws_plans SET status='cancelled',finished=unixepoch()
        WHERE ws=?1 AND status IN('pending_approval','queued') AND
         (actor=?2 OR id IN(SELECT plan_id FROM ws_reviews WHERE username=?2)
          OR actor IN(SELECT 'machine:'||id FROM ws_keys WHERE ws=?1 AND revoked IS NOT NULL))",
        params![w, user],
    )?;
    c.execute("UPDATE github_plans SET status='cancelled',payload='',finished_at=unixepoch()
        WHERE status='pending' AND actor IN(
          SELECT 'client:'||k.id FROM client_keys k JOIN access_key_profiles p ON p.key_kind='client' AND p.key_id=k.id
          WHERE p.workspace_id=?1 AND k.owner=?2 UNION SELECT 'workspace:'||id FROM ws_keys WHERE ws=?1 AND revoked IS NOT NULL)",params![w,user])?;
    c.execute("UPDATE iam_key_tools SET policy_revision=policy_revision+1 WHERE key_kind='client'
        AND key_id IN(SELECT k.id FROM client_keys k JOIN access_key_profiles p ON p.key_kind='client' AND p.key_id=k.id
        WHERE p.workspace_id=?1 AND k.owner=?2)",params![w,user])?;
    Ok(())
}
fn revoke_team(
    c: &Connection,
    org: &str,
    team: &str,
    by: &str,
    only: Option<&str>,
) -> AppResult<()> {
    let rows=c.prepare("SELECT b.ws,u.username FROM iam_team_spaces b LEFT JOIN iam_team_members t USING(org,team_id)
        LEFT JOIN iam_users u ON u.id=t.user_id WHERE b.org=?1 AND b.team_id=?2 AND (?3 IS NULL OR b.ws=?3)")?
        .query_map(params![org,team,only],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?)))?
        .collect::<Result<Vec<_>,_>>()?;
    let mut affected = BTreeSet::new();
    for (w, user) in rows {
        if let Some(user) = user {
            accounts::revoke_held(c, Some(&w), &user, by)?;
            c.execute(
                "DELETE FROM ws_invites WHERE ws=? AND issuer=?",
                params![w, user],
            )?;
        }
        affected.insert(w);
    }
    for w in affected {
        invalidate(c, &w)?
    }
    Ok(())
}

pub(super) async fn update(
    State(st): State<AppState>,
    a: Actor,
    Path(org): Path<String>,
    Json(mut data): Json<Value>,
) -> Reply {
    let rev = data
        .as_object_mut()
        .and_then(|o| o.remove("revision"))
        .and_then(|v| v.as_i64())
        .ok_or_else(conflict)?;
    let req: Change =
        serde_json::from_value(data).map_err(|_| bad("Invalid organization change"))?;
    let session = a.session.as_ref().ok_or_else(denied)?;
    if session.identity.role == "admin" {
        platform(&st, &a).await?
    }
    st.db
        .with_conn(move |c| {
            let tx = c.unchecked_transaction()?;
            verify_manager_session(&tx, &a)?;
            let actor = actor_id(&tx, &a)?;
            let result = update_tx(&tx, &org, rev, &actor, &a.name, req)?;
            tx.commit()?;
            Ok(Json(result))
        })
        .await
}

// Team membership and team bindings change access indirectly. Compare the
// reviewer's own before/after rights inside the same transaction, even if
// writes are currently frozen. A reviewer must not approve their own grant.
fn team_rights(
    c: &Connection,
    org: &str,
    who: &str,
    change: &Change,
) -> AppResult<BTreeSet<(String, String)>> {
    let mut rights = BTreeSet::new();
    if !matches!(
        change,
        Change::Team { .. }
            | Change::DeleteTeam { .. }
            | Change::Bind { .. }
            | Change::Unbind { .. }
    ) {
        return Ok(rights);
    }
    for ws in spaces(c, org)? {
        match evaluate_with(c, &ws, who, false) {
            Ok(decision) => {
                rights.insert((ws.clone(), "membership".into()));
                for p in decision.access.permissions {
                    rights.insert((ws.clone(), p));
                }
            }
            Err(AppError::Structured {
                status: StatusCode::FORBIDDEN,
                ..
            }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(rights)
}

pub(super) fn update_tx(
    c: &Connection,
    org: &str,
    rev: i64,
    actor: &str,
    by: &str,
    req: Change,
) -> AppResult<Value> {
    let (legacy, live) = c
        .query_row(
            "SELECT legacy,revision FROM iam_orgs WHERE id=?",
            [org],
            |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()?
        .ok_or_else(denied)?;
    if legacy {
        if !matches!(&req, Change::Adopt) {
            return Err(denied());
        }
        adopt(c, org, actor)?;
        change_revision(c, org, rev)?;
        note(c, org, actor, "organization.adopt", org, "success", &uid())?;
        return Ok(json!({"ok":true}));
    }
    actor_role(c, org, actor)?;
    if live != rev {
        return Err(conflict());
    }
    c.execute("UPDATE iam_approvals SET status='expired' WHERE org=? AND status='pending' AND expires_at<=unixepoch()",[org])?;
    if let Change::Review { id, approve } = req {
        let (issuer, subject, action, change, expires, digest) = c
            .query_row(
                "SELECT actor_id,subject_id,action,change,expires_at,digest FROM iam_approvals
             WHERE org=? AND id=? AND status='pending' AND revision=? AND expires_at>unixepoch()",
                params![org, id, rev],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?
            .ok_or_else(conflict)?;
        let expected = hash_session_token(
            &json!([org, id, rev, issuer, subject, action, change, expires]).to_string(),
        );
        if digest != expected {
            return Err(conflict());
        }
        let status = if approve {
            "approved"
        } else if actor == issuer {
            "cancelled"
        } else {
            "rejected"
        };
        if c.execute("UPDATE iam_approvals SET status=?,reviewer_id=? WHERE id=? AND org=? AND status='pending' AND expires_at>unixepoch()",
            params![status,actor,id,org])?!=1{return Err(conflict())}
        note(c, org, actor, "review", &issuer, status, &id)?;
        if !approve {
            return Ok(json!({"ok":true}));
        }
        let requested: Change = serde_json::from_str(&change)?;
        if actor == issuer
            || requested.subject(c, org)? != subject
            || matches!(&requested, Change::Transfer { .. }) != (subject.as_deref() == Some(actor))
        {
            return Err(denied());
        }
        let original: String = c.query_row(
            "SELECT username FROM iam_users WHERE id=?",
            [&issuer],
            |r| r.get(0),
        )?;
        let before = team_rights(c, org, by, &requested)?;
        let out = requested.apply(c, org, &issuer, subject.as_deref(), &original)?;
        if !team_rights(c, org, by, &requested)?.is_subset(&before) {
            return Err(denied());
        }
        change_revision(c, org, rev)?;
        note(
            c,
            org,
            &issuer,
            &action,
            subject.as_deref().unwrap_or(org),
            "success",
            &id,
        )?;
        return Ok(out);
    }
    let subject = req.subject(c, org)?;
    let change = serde_json::to_string(&req)?;
    let action = field(&json!(req), "action").to_owned();
    let id = uid();
    if req.needs_review(c, org, actor)? {
        // Run the exact validation and mutation in a savepoint. No external
        // effects occur here. Re-evaluate the entire operation on approval.
        c.execute_batch("SAVEPOINT preview")?;
        req.apply(c, org, actor, subject.as_deref(), by)?;
        c.execute_batch("ROLLBACK TO preview; RELEASE preview")?;
        if let Some(existing)=c.query_row("SELECT id FROM iam_approvals WHERE org=? AND actor_id=? AND revision=? AND change=? AND status='pending'",
            params![org,actor,rev,change],|r|r.get::<_,String>(0)).optional()?{
            return Ok(json!({"pending":true,"id":existing}))
        }
        if c.query_row(
            "SELECT COUNT(*)>=100 FROM iam_approvals WHERE org=? AND status='pending'",
            [org],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(conflict());
        }
        let expires = now() + 600;
        let digest = hash_session_token(
            &json!([org, id, rev, actor, subject, action, change, expires]).to_string(),
        );
        c.execute("INSERT INTO iam_approvals(id,org,actor_id,subject_id,revision,action,change,expires_at,digest)
            VALUES(?,?,?,?,?,?,?,?,?)",params![id,org,actor,subject,rev,action,change,expires,digest])?;
        note(
            c,
            org,
            actor,
            &action,
            subject.as_deref().unwrap_or(org),
            "pending",
            &id,
        )?;
        return Ok(json!({"pending":true,"id":id}));
    }
    let out = req.apply(c, org, actor, subject.as_deref(), by)?;
    change_revision(c, org, rev)?;
    note(
        c,
        org,
        actor,
        &action,
        subject.as_deref().unwrap_or(org),
        "success",
        &id,
    )?;
    Ok(out)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Join {
    token: String,
}
pub(super) async fn join(State(st): State<AppState>, a: Actor, Json(j): Json<Join>) -> Reply {
    let digest = hash_session_token(&j.token);
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let user=actor_id(&tx,&a)?;
        let (org,issuer,role,rev)=tx.query_row("SELECT i.org,i.issuer,i.role,o.revision FROM iam_invites i JOIN iam_orgs o ON o.id=i.org
            WHERE i.digest=? AND i.user_id=? AND i.expires_at>unixepoch()",params![digest,user],
            |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?))).optional()?.ok_or_else(denied)?;
        let manager=actor_role(&tx,&org,&issuer)?;
        if role=="owner" || (role=="admin" && manager.role!="owner"){return Err(denied())}
        role_caps(&tx,&org,&role)?;
        if tx.execute("INSERT INTO iam_members(org,user_id,role) VALUES(?,?,?)
            ON CONFLICT(org,user_id) DO UPDATE SET role=excluded.role WHERE excluded.role='admin' AND iam_members.disabled=0
            AND iam_members.role NOT IN('admin','owner') AND iam_members.expires_at IS NULL AND iam_members.denies='[]'",params![org,user,role])?!=1{
            return Err(denied())
        }
        tx.execute("DELETE FROM iam_invites WHERE digest=?",[digest])?;
        change_revision(&tx,&org,rev)?;
        note(&tx,&org,&user,"member.join",&issuer,"success",&uid())?;
        tx.commit()?;
        Ok(Json(json!({"ok":true,"id":org})))
    }).await
}
