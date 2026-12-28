use super::*;
fn digest(
    w: &str,
    actor: &str,
    action: &str,
    resource: &str,
    result: &str,
    at: i64,
    prev: &str,
) -> String {
    blake3::hash(
        json!(["ws.audit.v1", w, actor, action, resource, result, at, prev])
            .to_string()
            .as_bytes(),
    )
    .to_hex()
    .to_string()
}
pub(in crate::api) fn append(
    c: &Connection,
    actor: &str,
    w: &str,
    action: &str,
    resource: &str,
    result: &str,
) -> AppResult<()> {
    let prev = c
        .query_row(
            "SELECT digest FROM ws_audit WHERE ws=? ORDER BY id DESC LIMIT 1",
            [w],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_default();
    let at = now();
    let hash = digest(w, actor, action, resource, result, at, &prev);
    c.execute("INSERT INTO ws_audit(ws,actor,action,resource,result,at,previous,digest) VALUES(?,?,?,?,?,?,?,?)",params![w,actor,action,resource,result,at,prev,hash])?;
    let severity = if matches!(
        result,
        "failed" | "unknown" | "timeout" | "denied" | "error"
    ) {
        "warning"
    } else {
        "info"
    };
    c.execute("INSERT INTO ws_events(ws,actor,action,resource,result,at,severity) VALUES(?,?,?,?,?,?,?) ON CONFLICT(ws,resource,action) DO UPDATE SET actor=excluded.actor,result=excluded.result,at=excluded.at,severity=excluded.severity,seen=seen+1",params![w,actor,action,resource,result,at,severity])?;
    Ok(())
}
#[derive(Deserialize, Default)]
#[serde(default)]
pub(super) struct Filter {
    cursor: i64,
    limit: Option<usize>,
    action: String,
    actor: String,
    resource: String,
    export: bool,
}
pub(super) async fn history(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Query(q): Query<Filter>,
) -> Reply {
    st.db.with_conn(move|c|{
 let x=access(c,&a,&w)?;
 if !x.permits("audit.read")||!x.groups.is_empty()||a.session.is_none(){return Err(denied())}
 let n=q.limit.unwrap_or(100).clamp(1,500);
 let direction=if q.export{"> ?2 ORDER BY id ASC"}else{"< ?2 ORDER BY id DESC"};
 let cursor=if q.cursor<=0&&!q.export{i64::MAX}else{q.cursor.max(0)};
 let mut items=many(c,&format!("SELECT json_object('id',id,'actor',actor,'action',action,'resource',resource,'result',result,'at',at,'previous',previous,'digest',digest)
 FROM ws_audit WHERE ws=?1 AND (?3='' OR actor=?3) AND (?4='' OR action=?4) AND (?5='' OR resource=?5) AND id {direction} LIMIT ?6"),params![w,cursor,q.actor,q.action,q.resource,n+1])?;
 let more=items.len()>n;items.truncate(n);
 let last=items.last().and_then(|i|i["id"].as_i64()).unwrap_or(q.cursor);
 let head=c.query_row("SELECT digest FROM ws_audit WHERE ws=? ORDER BY id DESC LIMIT 1",[&w],|r|r.get::<_,String>(0)).optional()?;
 Ok(Json(json!({"items":items,"cursor":last,"more":more,"head":head,"workspace":w})))
 }).await
}
pub(super) async fn events(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Query(q): Query<Filter>,
) -> Reply {
    st.db.with_conn(move|c|{
 let x=access(c,&a,&w)?;
 if !x.permits("events.read"){return Err(denied())}
 let n=q.limit.unwrap_or(100).clamp(1,500);
 let mut rows=many(c,"SELECT json_object('id',e.id,'actor',e.actor,'action',e.action,'resource',e.resource,'result',e.result,'at',e.at,'severity',e.severity,'seen',e.seen)
 FROM ws_events e LEFT JOIN ws_resources r ON r.ws=e.ws AND r.id=e.resource
 WHERE e.ws=?1 AND (?2 OR ((?8 OR r.group_id IN(SELECT value FROM json_each(?3))) AND (?4 OR (r.kind='host' AND r.external_id IN (SELECT value FROM json_each(?5)))) AND (?6 OR r.kind NOT LIKE 'cloud_%') AND r.external_id NOT LIKE 'legacy:%'))
 ORDER BY e.at DESC,e.id DESC LIMIT ?7",params![w,x.permits("audit.read")&&x.groups.is_empty(),json!(x.groups).to_string(),x.hosts.is_empty(),json!(x.hosts).to_string(),x.permits("cloud.read"),n,x.groups.is_empty()])?;
 if x.permits("monitor.read"){
 let incidents=many(c,"SELECT json_object('id','incident:'||m.id,'actor','monitor','action',m.metric,'resource',r.id,'result',iif(m.resolved_at IS NULL,'open','resolved'),'at',unixepoch(coalesce(m.resolved_at,m.last_seen)),'severity',m.severity,'seen',1)
 FROM monitor_incidents m JOIN ws_resources r ON r.kind='host' AND m.host_id=r.external_id WHERE r.ws=?1 AND (?2 OR r.group_id IN(SELECT value FROM json_each(?3))) AND (?4 OR r.external_id IN(SELECT value FROM json_each(?5))) ORDER BY m.id DESC LIMIT ?6",params![w,x.groups.is_empty(),json!(x.groups).to_string(),x.hosts.is_empty(),json!(x.hosts).to_string(),n])?;
 rows.extend(incidents)
 }
 rows.sort_by_key(|v|std::cmp::Reverse(v["at"].as_i64()));rows.truncate(n);
 Ok(Json(json!({"items":rows})))
 }).await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn audit_chain() {
        let h = digest("a", "b", "c", "d", "e", 1, "");
        assert_ne!(h, digest("a", "b", "c", "d", "e", 1, &h));
        assert_ne!(h, digest("a", "b", "c", "d", "f", 1, ""));
    }
}

/// Export pages are newline-delimited JSON. Supply a previously recorded
/// checkpoint out of band to detect replacement of a complete chain.
pub fn verify_archive(path: &std::path::Path, checkpoint: &str) -> anyhow::Result<usize> {
    use std::io::{BufRead, BufReader};
    let mut previous = String::new();
    let mut workspace = String::new();
    let mut count = 0;
    let mut last = 0;
    for line in BufReader::new(std::fs::File::open(path)?).lines() {
        let page: Value = serde_json::from_str(&line?)?;
        let w = field(&page, "workspace");
        anyhow::ensure!(
            !w.is_empty() && (workspace.is_empty() || workspace == w),
            "Missing or changed workspace"
        );
        workspace = w.into();
        for item in page["items"]
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("Invalid archive page"))?
        {
            let at = item["at"]
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("Invalid timestamp"))?;
            let id = item["id"]
                .as_i64()
                .ok_or_else(|| anyhow::anyhow!("Invalid event number"))?;
            anyhow::ensure!(
                id > last && field(item, "previous") == previous,
                "Missing or reordered entry"
            );
            let hash = digest(
                w,
                field(item, "actor"),
                field(item, "action"),
                field(item, "resource"),
                field(item, "result"),
                at,
                &previous,
            );
            anyhow::ensure!(field(item, "digest") == hash, "Invalid event digest");
            last = id;
            previous = hash;
            count += 1;
        }
    }
    anyhow::ensure!(
        count > 0 && previous == checkpoint,
        "Missing or invalid archive checkpoint"
    );
    Ok(count)
}
