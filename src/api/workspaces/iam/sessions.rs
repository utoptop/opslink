use super::*;
pub(super) async fn index(State(st): State<AppState>, a: Actor) -> Reply {
    st.db.with_conn(move|c|{
        actor_id(c,&a)?;
        let current=&a.session.as_ref().ok_or_else(denied)?.token_hash;
        let sessions=many(c,"SELECT json_object('id',d.id,'device',d.device,'current',json(iif(d.token=?1,'true','false')),
               'created_at',s.created_at,'expires_at',s.expires_at,'last_seen_at',s.last_seen_at)
            FROM iam_devices d JOIN identities i USING(token) JOIN sessions s ON s.token_hash=i.token
            WHERE i.username=?2 AND unixepoch(s.expires_at)>unixepoch() ORDER BY d.token=?1 DESC,s.last_seen_at DESC",
            params![current,a.name])?;
        Ok(Json(json!({"sessions":sessions})))
    }).await
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub(super) struct Revoke {
    id: Option<String>,
    others: bool,
}
pub(super) async fn revoke(State(st): State<AppState>, a: Actor, Json(q): Json<Revoke>) -> Reply {
    if q.others == q.id.is_some() {
        return Err(bad("Select one other session or all other sessions"));
    }
    st.db.with_conn(move|c|{
        let tx=c.unchecked_transaction()?;
        let actor=actor_id(&tx,&a)?;
        let current=&a.session.as_ref().ok_or_else(denied)?.token_hash;
        let count=tx.execute("DELETE FROM sessions WHERE token_hash!=? AND token_hash IN(
            SELECT d.token FROM iam_devices d JOIN identities i USING(token) WHERE i.username=? AND (d.id=? OR ?))",
            params![current,a.name,q.id,q.others])?;
        if !q.others && count!=1{return Err(denied())}
        let trace=uid();
        tx.execute("INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
            VALUES(?,'security','session.revoke',?,'success',?)",params![chrono::Utc::now().to_rfc3339(),a.name,
            json!({"actor_id":actor,"count":count,"trace_id":trace}).to_string()])?;
        tx.commit()?;
        Ok(Json(json!({"revoked":count,"trace_id":trace})))
    }).await
}
