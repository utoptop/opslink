use super::*;

fn summary(c: &Connection, org: &str, id: &str, username: &str) -> AppResult<Value> {
    let (name, legacy, revision) = c
        .query_row(
            "SELECT name,legacy,revision FROM iam_orgs WHERE id=?",
            [org],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, bool>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(denied)?;
    let (role, manager) = if legacy {
        let role:String=c.query_row("SELECT m.role FROM ws_members m JOIN iam_spaces s ON m.ws=s.ws
            WHERE s.org=? AND m.username=? AND m.disabled=0 AND m.group_ids='[]' AND m.role IN('owner','admin')",
            params![org,username],|r|r.get(0)).optional()?.ok_or_else(denied)?;
        (role, true)
    } else {
        let m = membership(c, org, id)?;
        let manage = m.manager();
        (m.role, manage)
    };
    let mut spaces=many(c,"SELECT json_object('id',s.ws,'name',w.name,'paused',json(iif(s.paused,'true','false')),'denies',json(s.denies))
        FROM iam_spaces s JOIN ws_spaces w ON w.id=s.ws WHERE s.org=? ORDER BY w.name,s.ws",[org])?;
    if !manager {
        spaces.retain(|s| evaluate(c, field(s, "id"), username).is_ok());
    }
    Ok(
        json!({"id":org,"name":name,"legacy":legacy,"revision":revision,"role":role,"can_manage":manager,"spaces":spaces}),
    )
}

pub(super) async fn index(State(st): State<AppState>, a: Actor) -> Reply {
    st.db.with_conn(move|c|{
        let id=actor_id(c,&a)?;
        let orgs=c.prepare("SELECT org FROM iam_members WHERE user_id=? AND disabled=0 AND (expires_at IS NULL OR expires_at>unixepoch())
            UNION SELECT s.org FROM iam_spaces s JOIN iam_orgs o ON s.org=o.id JOIN ws_members m ON m.ws=s.ws
            WHERE o.legacy=1 AND m.username=? AND m.disabled=0 AND m.group_ids='[]' AND m.role IN ('owner','admin') ORDER BY org")?
            .query_map(params![id,a.name],|r|r.get::<_,String>(0))?.collect::<Result<Vec<_>,_>>()?;
        let organizations=orgs.iter().map(|org|summary(c,org,&id,&a.name)).collect::<AppResult<Vec<_>>>()?;
        Ok(Json(json!({"organizations":organizations,"user_id":id,"username":a.name,"permissions":ALL})))
    }).await
}

pub(super) async fn detail(State(st): State<AppState>, a: Actor, Path(org): Path<String>) -> Reply {
    st.db.with_conn(move|c|{
        let id=actor_id(c,&a)?;
        let mut data=summary(c,&org,&id,&a.name)?;
        if data["can_manage"]!=true{return Err(denied())}
        let legacy=data["legacy"]==true;
        let members=if legacy{
            many(c,"SELECT json_object('user_id',u.id,'username',m.username,'role',m.role,
                'disabled',json(iif(m.disabled OR p.disabled,'true','false')),'denies',json('[]'),'expires_at',NULL)
                FROM ws_members m JOIN iam_spaces s ON s.ws=m.ws JOIN iam_users u USING(username) JOIN users p USING(username)
                WHERE s.org=? ORDER BY m.username",[&org])?
        }else{
            many(c,"SELECT json_object('user_id',u.id,'username',u.username,'role',m.role,
                'disabled',json(iif(m.disabled OR p.disabled,'true','false')),'denies',json(m.denies),'expires_at',m.expires_at)
                FROM iam_members m JOIN iam_users u ON u.id=m.user_id JOIN users p USING(username)
                WHERE m.org=? ORDER BY u.username",[&org])?
        };
        data["members"]=json!(members);
        data["teams"]=json!(many(c,"SELECT json_object('id',t.id,'name',t.name,'denies',json(t.denies),
            'user_ids',json((SELECT json_group_array(user_id) FROM iam_team_members WHERE org=t.org AND team_id=t.id)))
            FROM iam_teams t WHERE org=? ORDER BY t.name",[&org])?);
        data["bindings"]=json!(many(c,"SELECT json_object('workspace_id',ws,'team_id',team_id,'role',role)
            FROM iam_team_spaces WHERE org=? ORDER BY ws,team_id",[&org])?);
        let mut roles=many(c,"SELECT json_object('name',name,'permissions',json(permissions),'builtin',json('false'))
            FROM iam_roles WHERE org=? ORDER BY name",[&org])?;
        for r in ROLES{
            roles.push(json!({"name":r,"permissions":permissions(c,"",r)?,"builtin":true}));
        }
        data["roles"]=json!(roles);
        data["approvals"]=json!(many(c,"SELECT json_object('id',p.id,'actor',u.username,'action',p.action,
            'change',json(p.change),'expires_at',p.expires_at,'digest',p.digest) FROM iam_approvals p JOIN iam_users u ON p.actor_id=u.id
            WHERE p.org=? AND p.revision=? AND p.expires_at>unixepoch() AND p.status='pending' ORDER BY p.created_at",
            params![org,data["revision"].as_i64()])?);
        Ok(Json(data))
    }).await
}

#[derive(Deserialize)]
pub(super) struct Target {
    workspace_id: String,
    username: String,
}
pub(super) async fn effective(
    State(st): State<AppState>,
    a: Actor,
    Path(org): Path<String>,
    Query(q): Query<Target>,
) -> Reply {
    st.db.with_conn(move|c|{
        let id=actor_id(c,&a)?;
        let meta=summary(c,&org,&id,&a.name)?;
        if (a.name!=q.username && meta["can_manage"]!=true) ||
          !c.prepare_cached("SELECT 1 FROM iam_spaces WHERE org=? AND ws=?")?.exists(params![org,q.workspace_id])?{
            return Err(denied())
        }
        let w=&q.workspace_id;
        let decision=if meta["legacy"]==true{
            let access=access(c,&Actor{name:q.username.clone(),session:None,proof:None},w)?;
            let sources=vec![json!({"name":format!("direct/{}",access.role),"permissions":access.permissions,"denies":[]})];
            Decision{access,sources,denied:BTreeSet::new()}
        }else{
            evaluate(c,w,&q.username)?
        };
        let x=decision.access;
        Ok(Json(json!({"permissions":x.permissions,"role":x.role,"groups":x.groups,"sources":decision.sources,
            "denied":decision.denied,"username":q.username,"workspace_id":w,"organization_id":org})))
    }).await
}

#[derive(Deserialize)]
pub(super) struct Filter {
    before: Option<i64>,
    limit: Option<u32>,
    operation: Option<String>,
    actor_id: Option<String>,
}

pub(super) async fn audit_page(
    State(st): State<AppState>,
    a: Actor,
    Path(org): Path<String>,
    Query(q): Query<Filter>,
) -> Reply {
    st.db.with_conn(move|c|{
        let id=actor_id(c,&a)?;
        let m=membership(c,&org,&id)?;
        if !matches!(m.role.as_str(),"owner"|"admin"|"auditor") || m.denies.iter().any(|s|s=="audit.read"){return Err(denied())}
        let n=q.limit.unwrap_or(50).clamp(1,500) as usize;
        let mut items=many(c,"SELECT json_object('seq',seq,'actor_id',actor_id,'operation',operation,'subject',subject,
          'outcome',outcome,'at',at,'trace_id',trace_id,'task_id',(SELECT id FROM iam_approvals a WHERE a.id=trace_id AND a.org=iam_events.org)) FROM iam_events
          WHERE org=?1 AND seq<?2 AND (?3 IS NULL OR operation=?3) AND (?4 IS NULL OR actor_id=?4)
          ORDER BY seq DESC LIMIT ?5",params![org,q.before.unwrap_or(i64::MAX),q.operation,q.actor_id,n+1])?;
        let next=(items.len()>n).then(||items[n-1]["seq"].clone());
        items.truncate(n);
        Ok(Json(json!({"items":items,"next_before":next})))
    }).await
}
