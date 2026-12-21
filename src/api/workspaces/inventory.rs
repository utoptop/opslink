use super::*;
use accounts::{manage, write};
use axum::response::sse::{Event, KeepAlive, Sse};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    name: String,
    project: String,
    environment: String,
}
pub(super) async fn groups(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Group>,
) -> Reply {
    manage(st, a, w, "inventory.manage", move |c, a, w| {
        let id = uid();
        if !matches!(
            d.environment.as_str(),
            "production" | "test" | "development"
        ) {
            return Err(bad("Invalid environment"));
        }
        if c.execute(
            "INSERT OR IGNORE INTO ws_groups VALUES(?,?,?,?,?)",
            params![
                w,
                id,
                text(&d.name, 96)?,
                text(&d.project, 96)?,
                d.environment
            ],
        )? != 1
        {
            return Err(conflict());
        }
        audit(c, a, w, "group.create", &id, "ok")?;
        Ok(json!({"id":id}))
    })
    .await
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub(super) struct Resource {
    id: String,
    version: i64,
    remove: bool,
    name: String,
    external_id: String,
    kind: String,
    group_id: String,
    labels: Vec<String>,
}
pub(super) fn resource(c: &Connection, x: &Access, w: &str, id: &str) -> AppResult<Value> {
    let mut r = many(
        c,
        "SELECT json_object('id',r.id,'group_id',r.group_id,'kind',r.kind,'external_id',r.external_id,'version',r.version,'environment',g.environment,'name',r.name,'state',r.state) FROM ws_resources r JOIN ws_groups g ON r.ws=g.ws AND r.group_id=g.id WHERE r.ws=? AND r.id=?",
        params![w, id],
    )?;
    let r = r.pop().ok_or_else(denied)?;
    if !x.resource(
        field(&r, "group_id"),
        field(&r, "kind"),
        field(&r, "external_id"),
    ) {
        return Err(denied());
    }
    Ok(r)
}
pub(super) async fn upsert(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(mut d): Json<Resource>,
) -> Reply {
    if d.kind == "host" {
        platform(&st, &a).await?
    }
    write(st,a,w,"inventory.manage",move|c,a,w|{
 let x=access(c,a,w)?;
 if d.labels.len()>24{return Err(bad("Too many labels"))}
 for l in &d.labels{text(l,64)?;}
 if !d.id.is_empty(){
 let prev=resource(c,&x,w,&d.id)?;
 let kind=field(&prev,"kind");
 if kind.starts_with("cloud_")||kind=="host"&&(w=="personal"||d.kind!="host")||d.id.starts_with("legacy:"){return Err(denied())}
 let changed=if d.remove{
 c.execute("DELETE FROM ws_resources WHERE ws=? AND id=? AND version=?",params![w,d.id,d.version])?
 }else{
 if kind=="host"{return Err(denied())}
 c.execute("UPDATE ws_resources SET name=?,labels=?,version=version+1,updated=unixepoch() WHERE ws=? AND id=? AND version=?",params![text(&d.name,128)?,json!(d.labels).to_string(),w,d.id,d.version])?
 };
 if changed!=1{return Err(conflict())}
 audit(c,a,w,if d.remove{"resource.remove"}else{"resource.update"},&d.id,"ok")?;
 return Ok(json!({"id":d.id,"deleted":d.remove}))
 }
 if !x.group(&d.group_id)||!c.query_row("SELECT EXISTS(SELECT 1 FROM ws_groups WHERE ws=? AND id=?)",params![w,d.group_id],|r|r.get::<_,bool>(0))?{return Err(denied())}
 match d.kind.as_str(){
 "host" if w!="personal"&&x.role=="owner"=>{d.name=c.query_row("SELECT name FROM hosts WHERE id=?",[&d.external_id],|r|r.get(0)).optional()?.ok_or_else(denied)?},
 "database"|"container"|"compose"|"domain"|"proxy"|"ip"|"storage"|"service"|"application"|"terminal"|"dns"=>{},
 _=>return Err(bad("Not a registrable resource kind"))
 }
 if d.external_id.starts_with("legacy:"){return Err(bad("Reserved resource identifier"))}
 let id=uid();
 if c.execute("INSERT OR IGNORE INTO ws_resources(ws,id,group_id,kind,name,external_id,labels) VALUES(?,?,?,?,?,?,?)",params![w,id,d.group_id,d.kind,text(&d.name,128)?,text(&d.external_id,256)?,json!(d.labels).to_string()])?!=1{return Err(conflict())}
 audit(c,a,w,"resource.add",&id,"ok")?;Ok(json!({"id":id,"version":1}))
 }).await
}
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Page {
    cursor: i64,
    limit: Option<usize>,
    scope: Option<String>,
}
fn page(c: &Connection, a: &Actor, w: &str, q: &Page) -> AppResult<Value> {
    let x = access(c, a, w)?;
    if !x.permits("inventory.read") {
        return Err(denied());
    }
    let scope =
        hash_session_token(&json!([w, a.name, x.groups, x.hosts, x.permissions]).to_string());
    let reset = q.scope.as_ref().is_some_and(|s| s != &scope);
    let start = if reset { 0 } else { q.cursor.max(0) };
    let n = q.limit.unwrap_or(100).clamp(1, 500);
    let mut rows=many(c,"SELECT json_object('id',m.id,'group_id',m.group_id,'kind',m.kind,'external_id',m.external_id,'name',coalesce(r.name,''),'state',coalesce(r.state,'removed'),'labels',json(coalesce(r.labels,'[]')),'version',r.version,'updated',m.changed,'seq',m.seq,'deleted',json(iif(m.deleted,'true','false')))
 FROM ws_changes m LEFT JOIN ws_resources r ON r.ws=m.ws AND r.id=m.id WHERE m.ws=?1 AND m.seq>?2 AND (?3 OR m.group_id IN(SELECT value FROM json_each(?4))) AND (?5 OR (m.kind='host' AND m.external_id IN (SELECT value FROM json_each(?6)))) AND (?7 OR m.kind NOT LIKE 'cloud_%')
 AND (?9 OR m.external_id NOT LIKE 'legacy:%') AND (m.deleted=0 OR ?2>0) ORDER BY m.seq LIMIT ?8",params![w,start,x.groups.is_empty(),json!(x.groups).to_string(),x.hosts.is_empty(),json!(x.hosts).to_string(),x.permits("cloud.read"),n+1,x.role=="owner"])?;
    let more = rows.len() > n;
    rows.truncate(n);
    let cursor = rows.last().and_then(|r| r["seq"].as_i64()).unwrap_or(start);
    let edges=many(c,"WITH visible AS (SELECT id FROM ws_resources WHERE ws=?1 AND (?2 OR group_id IN(SELECT value FROM json_each(?3))) AND (?4 OR (kind='host' AND external_id IN (SELECT value FROM json_each(?5)))) AND (?6 OR kind NOT LIKE 'cloud_%') AND (?7 OR external_id NOT LIKE 'legacy:%'))
 SELECT json_object('source',source,'target',target,'relation',relation,'confirmed',json(iif(confirmed,'true','false'))) FROM ws_edges WHERE ws=?1 AND source IN visible AND target IN visible ORDER BY source,target LIMIT 2001",params![w,x.groups.is_empty(),json!(x.groups).to_string(),x.hosts.is_empty(),json!(x.hosts).to_string(),x.permits("cloud.read"),x.role=="owner"])?;
    let mut counts = std::collections::BTreeMap::new();
    for e in &edges {
        if e["confirmed"] == true {
            *counts.entry(field(e, "target")).or_insert(0) += 1
        }
    }
    let shared = counts
        .into_iter()
        .filter_map(|(id, count)| (count > 1).then_some(id))
        .collect::<Vec<_>>();
    Ok(
        json!({"items":rows,"cursor":cursor,"edges":edges,"graph_limited":edges.len()>2000,"more":more,"shared":shared,"scope":scope,"reset":reset}),
    )
}
pub(super) async fn read(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Query(q): Query<Page>,
) -> Reply {
    st.db
        .with_conn(move |c| Ok(Json(page(c, &a, &w, &q)?)))
        .await
}
pub(super) async fn stream(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Query(q): Query<Page>,
) -> AppResult<impl axum::response::IntoResponse> {
    let check = (a.clone(), w.clone());
    st.db
        .with_conn(move |c| require(c, &check.0, &check.1, "inventory.read", None))
        .await?;
    let slot = st
        .client_traffic
        .slots(&format!("events:{}", a.name), 3)
        .try_acquire_owned()
        .map_err(|_| bad("Too many subscriptions"))?;
    let events = futures_util::stream::unfold(
        (st, a, w, q, 0_u64, slot),
        |(st, a, w, q, delay, slot)| async move {
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            let (actor, ws) = (a.clone(), w.clone());
            let (v, mut q) = st
                .db
                .with_conn(move |c| Ok((page(c, &actor, &ws, &q)?, q)))
                .await
                .ok()?;
            q.cursor = v["cursor"].as_i64()?;
            q.scope = Some(field(&v, "scope").into());
            let delay = if v["more"] == true { 500 } else { 5000 };
            Some((
                Ok::<_, std::convert::Infallible>(
                    Event::default()
                        .event("inventory")
                        .id(q.cursor.to_string())
                        .data(v.to_string()),
                ),
                (st, a, w, q, delay, slot),
            ))
        },
    );
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Edge {
    source: String,
    target: String,
    relation: String,
    confirmed: bool,
    #[serde(default)]
    remove: bool,
}
pub(super) async fn link(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    Json(d): Json<Edge>,
) -> Reply {
    write(st,a,w,"inventory.manage",move|c,a,w|{
 let x=access(c,a,w)?;
 resource(c,&x,w,&d.source)?;resource(c,&x,w,&d.target)?;
 if d.source==d.target||!matches!(d.relation.as_str(),"depends_on"|"routes_to"|"resolves_to"|"runs_on"|"uses"){return Err(bad("Invalid dependency"))}
 if d.remove{
 c.execute("DELETE FROM ws_edges WHERE ws=? AND source=? AND target=?",params![w,d.source,d.target])?;
 }else{
 c.execute("INSERT INTO ws_edges VALUES(?,?,?,?,?) ON CONFLICT(ws,source,target) DO UPDATE SET relation=excluded.relation,confirmed=excluded.confirmed",params![w,d.source,d.target,d.relation,d.confirmed])?;
 }
 c.execute("UPDATE ws_resources SET version=version+1,updated=unixepoch() WHERE ws=? AND id IN(?,?)",params![w,d.source,d.target])?;
 audit(c,a,w,if d.remove{"link.remove"}else{"link.set"},&d.source,"ok")?;Ok(json!({"ok":true}))
 }).await
}
pub(super) async fn monitor(State(st): State<AppState>, a: Actor, Path(w): Path<String>) -> Reply {
    let (aa, ww) = (a.clone(), w.clone());
    let mut rows=st.db.with_conn(move |c|{
 require(c,&aa,&ww,"monitor.read",None)?;
 let x=access(c,&aa,&ww)?;
 many(c,"SELECT json_object('id',r.id,'name',r.name,'group_id',r.group_id,'host_id',r.external_id,'sampled_at',m.sampled_at,'cpu_percent',m.cpu_percent,'mem_used_percent',m.mem_used_percent,'disk_max_percent',m.disk_max_percent,'collection_ms',iif(json_valid(m.payload_json),json_extract(m.payload_json,'$.collection_ms'),NULL),'docker_status',iif(json_valid(m.payload_json),json_extract(m.payload_json,'$.docker_status'),NULL),'docker_available',json(iif(json_valid(m.payload_json),m.payload_json->'$.docker_available',NULL))) FROM ws_resources r LEFT JOIN host_metrics m ON m.id=(SELECT id FROM host_metrics WHERE host_id=r.external_id ORDER BY sampled_at DESC LIMIT 1) WHERE r.ws=?1 AND r.kind='host' AND (?2 OR r.group_id IN(SELECT value FROM json_each(?3))) AND (?4 OR r.external_id IN(SELECT value FROM json_each(?5))) ORDER BY r.name",params![ww,x.groups.is_empty(),json!(x.groups).to_string(),x.hosts.is_empty(),json!(x.hosts).to_string()])
 }).await?;
    crate::api::monitor::decorate_fleet(&st, &mut rows).await?;
    st.db
        .with_conn(move |c| {
            let x = access(c, &a, &w)?;
            if !x.permits("monitor.read") {
                return Err(denied());
            }
            for r in &rows {
                resource(c, &x, &w, field(r, "id"))?;
            }
            Ok(Json(json!({"hosts":rows})))
        })
        .await
}
