//! Advisory DNS failover. Only completed, already-authorized probe summaries may feed the ledger.
//! No executor, DNS mutation, URL input, credential access or on-demand probes.
use super::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub(super) fn routes() -> Router<AppState> {
    Router::new()
        .route("/{id}/failover", get(index).post(create))
        .route("/{id}/failover/{policy}", axum::routing::delete(remove))
}
const AGE: i64 = 120;
const DEBOUNCE: i64 = 20;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    dns4: String,
    dns6: String,
    primary: String,
    backup: String,
    witness: String,
    key_id: String,
    primary_v4: Ipv4Addr,
    primary_v6: Ipv6Addr,
    backup_v4: Ipv4Addr,
    backup_v6: Ipv6Addr,
    threshold: u8,
    recovery_threshold: u8,
    cooldown_secs: i64,
}
impl Policy {
    fn ids(&self) -> [&str; 5] {
        [
            &self.dns4,
            &self.dns6,
            &self.primary,
            &self.backup,
            &self.witness,
        ]
    }
    fn valid(&self) -> bool {
        let ids = self.ids();
        ids.iter()
            .enumerate()
            .all(|(i, s)| !s.is_empty() && s.len() <= 128 && !ids[..i].contains(s))
            && (2..=10).contains(&self.threshold)
            && (2..=10).contains(&self.recovery_threshold)
            && (120..=86400).contains(&self.cooldown_secs)
            && self.primary_v4 != self.backup_v4
            && self.primary_v6 != self.backup_v6
            && [self.primary_v4, self.backup_v4].iter().all(|ip| {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && !ip.is_broadcast()
                    && !ip.is_link_local()
            })
            && [self.primary_v6, self.backup_v6].iter().all(|ip| {
                !ip.is_unspecified()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && !ip.is_unicast_link_local()
                    && ip.to_ipv4_mapped().is_none()
            })
    }
    fn addresses(&self) -> [IpAddr; 4] {
        [
            self.primary_v4.into(),
            self.primary_v6.into(),
            self.backup_v4.into(),
            self.backup_v6.into(),
        ]
    }
}
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Observation {
    at: i64,
    up: bool,
}
#[derive(Default, Serialize, Deserialize)]
struct Ledger {
    samples: [Option<Observation>; 4],
    active_backup: Option<bool>,
    last_round: i64,
    // Bound validity by the oldest observation, even when the fourth probe arrives late.
    #[serde(default)]
    valid_until: i64,
    rounds: u8,
    status: String,
    alert: Option<String>,
    cooldown_until: i64,
}
impl Ledger {
    fn reset(&mut self, reason: &str) {
        self.samples = [None; 4];
        self.rounds = 0;
        self.alert = None;
        self.last_round = 0;
        self.valid_until = 0;
        self.status = reason.to_string();
    }
    fn validate(&mut self, t: i64, backup: bool) {
        if self.active_backup != Some(backup) {
            self.reset("awaiting_dual_stack");
            self.active_backup = Some(backup)
        }
        if self.last_round != 0 && (t > self.valid_until || t < self.last_round)
            || self
                .samples
                .iter()
                .flatten()
                .any(|s| !(0..=AGE).contains(&(t - s.at)))
        {
            self.reset("stale_probes")
        }
    }
    // One fresh sample per target and family per complete round. Repeated packets cannot
    // count as separate rounds. Any contradictory evidence withdraws a pending suggestion.
    fn observe(
        &mut self,
        p: &Policy,
        backup: bool,
        index: usize,
        value: Option<bool>,
        t: i64,
    ) -> Option<&'static str> {
        self.validate(t, backup);
        let Some(up) = value else {
            self.reset("unverified_probe");
            return None;
        };
        if self.samples[index].is_some_and(|s| s.at == t && s.up != up) {
            self.reset("conflicting_probes");
            return None;
        }
        if up != (backup || index >= 2) {
            self.rounds = 0;
            self.alert = None;
            self.status = "awaiting_dual_stack".into()
        }
        if self.last_round != 0 && t - self.last_round < DEBOUNCE {
            return None;
        }
        self.samples[index] = Some(Observation { at: t, up });
        if self.samples.iter().any(Option::is_none) {
            return None;
        }
        let checks = self.samples.map(|s| s.is_some_and(|x| x.up));
        self.valid_until = self
            .samples
            .iter()
            .flatten()
            .map(|s| s.at)
            .min()
            .unwrap_or(t)
            + AGE;
        self.last_round = t;
        self.samples = [None; 4];
        let valid = if backup {
            checks == [true, true, true, true]
        } else {
            checks == [false, false, true, true]
        };
        if !valid {
            self.status = if checks[0] != checks[1] || checks[2] != checks[3] {
                "split_stack"
            } else if !checks[2] {
                "backup_unhealthy"
            } else if backup {
                "waiting_for_recovery"
            } else {
                "primary_healthy"
            }
            .into();
            self.rounds = 0;
            self.alert = None;
            return None;
        }
        if self.alert.is_some() {
            return None;
        }
        if t < self.cooldown_until {
            self.status = "cooldown".into();
            self.rounds = 0;
            return None;
        }
        self.rounds = self.rounds.saturating_add(1);
        if self.rounds
            < (if backup {
                p.recovery_threshold
            } else {
                p.threshold
            })
        {
            self.status = "debouncing".into();
            return None;
        }
        let action = if backup {
            "review_restore"
        } else {
            "review_failover"
        };
        self.alert = Some(action.into());
        self.status = "awaiting_review".into();
        self.cooldown_until = t + p.cooldown_secs;
        Some(action)
    }
}

struct Evidence {
    hosts: [String; 3],
    binding: String,
    active_backup: bool,
    blocked: Option<&'static str>,
}
fn eligible(c: &Connection, w: &str, actor: &Actor) -> AppResult<()> {
    if actor
        .session
        .as_ref()
        .is_none_or(|s| s.identity.role != "admin")
    {
        return Err(denied());
    }
    for cap in [
        "policy.manage",
        "inventory.read",
        "cloud.read",
        "monitor.read",
    ] {
        require(c, actor, w, cap, None)?
    }
    let x = access(c, actor, w)?;
    if x.role != "owner" || !x.groups.is_empty() {
        return Err(denied());
    }
    Ok(())
}
// Do not disclose dependency IDs of any other tenant or group. Multi-hop convergence,
// cycles, incomplete links, unknown branches and extra consumers all block a recommendation.
fn dependencies(c: &Connection, w: &str, p: &Policy, active: &str, group: &str) -> AppResult<bool> {
    let declared=c.query_row("SELECT count(*) FROM ws_edges WHERE ws=? AND source IN (?,?) AND target=? AND confirmed=1 AND relation IN('routes_to','resolves_to')",params![w,p.dns4,p.dns6,active],|r|r.get::<_,i64>(0))?;
    if declared != 2 {
        return Ok(false);
    }
    let unsafe_graph=c.query_row("WITH RECURSIVE branch(root,node) AS (
        SELECT ?2,?2 UNION SELECT ?3,?3 UNION SELECT b.root,e.target FROM branch b JOIN ws_edges e ON e.ws=?1 AND e.source=b.node AND e.confirmed=1 LIMIT 513)
        ,walk(start,node) AS (
            SELECT source,target FROM ws_edges WHERE ws=?1 AND source IN (SELECT node FROM branch)
            UNION SELECT x.start,e.target FROM walk x JOIN ws_edges e ON e.ws=?1 AND e.source=x.node LIMIT 4097)
        SELECT (SELECT count(*) FROM branch)>512 OR (SELECT count(*) FROM walk)>4096 OR EXISTS(SELECT 1 FROM walk WHERE start=node)
        OR EXISTS(SELECT 1 FROM branch b JOIN ws_resources r ON r.ws=?1 AND r.id=b.node WHERE r.group_id!=?6 OR r.state='missing')
        OR EXISTS(SELECT node FROM branch GROUP BY node HAVING count(*)>1)
        OR EXISTS(SELECT 1 FROM ws_edges e WHERE e.ws=?1 AND (
             (e.source IN(?4,?5) AND (e.target!=?7 OR e.confirmed=0))
             OR (e.source IN(SELECT node FROM branch) AND (e.confirmed=0 OR e.target IN(?2,?3,?4,?5)))
             OR (e.target IN(SELECT node FROM branch) AND e.source NOT IN(?4,?5) AND e.source NOT IN(SELECT node FROM branch))))",
        params![w,p.primary,p.backup,p.dns4,p.dns6,group,active],|r|r.get::<_,bool>(0))?;
    Ok(!unsafe_graph)
}
fn evidence(c: &Connection, w: &str, owner: &str, p: &Policy, t: i64) -> AppResult<Evidence> {
    super::iam_check(c,w,owner,"policy.manage",None)?;
    super::iam_check(c,w,owner,"cloud.write",None)?;
    // Pin one legacy key to one workspace policy. Every host must be in its static targets.
    let grant=c.query_row("SELECT k.generation,coalesce(a.serial,0),coalesce(a.version,0)
        FROM client_keys k JOIN users u ON k.owner=u.username JOIN ws_members m ON m.username=k.owner
        LEFT JOIN client_access a ON a.key_id=k.id
        WHERE m.ws=? AND m.role='owner' AND m.disabled=0 AND m.group_ids='[]' AND k.owner=? AND k.id=? AND k.revoked IS NULL AND k.expires>?
        AND u.role='admin' AND u.disabled=0 AND coalesce(a.disabled,0)=0 AND 'network' IN(SELECT value FROM json_each(k.scopes))
        AND (coalesce(a.tools,'[]')='[]' OR 'network_probe' IN(SELECT value FROM json_each(a.tools)))
        AND (json_extract(a.actions,'$.network_probe') IS NULL OR 'https' IN (SELECT value FROM json_each(a.actions,'$.network_probe')))",
        params![w,owner,p.key_id,t],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()?.ok_or_else(denied)?;
    let mut hosts: [String; 3] = Default::default();
    let mut fingerprints = Vec::new();
    let mut group = String::new();
    for (i, rid) in [&p.primary, &p.backup, &p.witness].into_iter().enumerate() {
        let (g,h,stamp)=c.query_row("SELECT r.group_id,h.id,json_array(h.id,h.hostname,h.port,h.username,h.jump_host_id,k.fingerprint)
            FROM ws_resources r JOIN hosts h ON h.id=r.external_id JOIN known_hosts k ON k.hostname=h.hostname AND k.port=h.port
            JOIN client_targets t ON t.host_id=h.id AND t.key_id=? WHERE r.ws=? AND r.id=? AND r.kind='host'",
            params![p.key_id,w,rid],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?))).optional()?.ok_or_else(denied)?;
        if i != 0 && group != g {
            return Err(denied());
        }
        group = g;
        hosts[i] = h;
        fingerprints.push(stamp);
    }
    let mut dns = Vec::new();
    for id in [&p.dns4, &p.dns6] {
        let data=c.query_row("SELECT r.name,i.account,json_extract(i.details,'$.type'),json_extract(i.details,'$.address'),
            a.enabled AND a.status='synced' AND (a.expires IS NULL OR a.expires>?1) AND (?1-a.last_sync) BETWEEN 0 AND 900
            AND coalesce(json_extract(i.details,'$.proxied'),0)=0 AND a.lease IS NULL
            FROM ws_resources r JOIN ws_cloud_items i ON i.ws=r.ws AND i.resource=r.id JOIN ws_cloud_accounts a ON a.ws=i.ws AND a.id=i.account
            WHERE r.ws=?2 AND r.id=?3 AND r.group_id=?4 AND a.group_id=?4 AND r.kind='cloud_dns' AND r.state='discovered'",
            params![t,w,id,group],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,bool>(4)?))).optional()?.ok_or_else(denied)?;
        dns.push(data);
    }
    if dns[0].0 != dns[1].0 || dns[0].1 != dns[1].1 || dns[0].2 != "A" || dns[1].2 != "AAAA" {
        return Err(denied());
    }
    let n=c.query_row("SELECT count(*) FROM ws_cloud_items i JOIN ws_resources r ON r.ws=i.ws AND r.id=i.resource WHERE i.ws=? AND i.account=? AND r.name=? AND r.kind='cloud_dns' AND r.state='discovered' AND json_extract(i.details,'$.type') IN('A','AAAA')",params![w,dns[0].1,dns[0].0],|r|r.get::<_,i64>(0))?;
    let pair = (
        dns[0].3.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok()),
        dns[1].3.as_deref().and_then(|s| s.parse::<Ipv6Addr>().ok()),
    );
    let backup = pair == (Some(p.backup_v4), Some(p.backup_v6));
    let active = if backup { &p.backup } else { &p.primary };
    let blocked=if !dns[0].4||!dns[1].4||n!=2||!backup&&pair!=(Some(p.primary_v4),Some(p.primary_v6)){Some("dns_stale_or_drift")}
        else if !dependencies(c,w,p,active,&group)?{Some("dependency_conflict")}
        else if !c.query_row("SELECT coalesce((?2-(SELECT unixepoch(sampled_at) FROM host_metrics WHERE host_id=?1 ORDER BY sampled_at DESC LIMIT 1)) BETWEEN 0 AND ?3,0)",params![hosts[2],t,AGE],|r|r.get::<_,bool>(0))?{Some("witness_stale")}
        else{None};
    let binding = hash_session_token(
        &json!([w, owner, p, group, fingerprints, grant, dns[0].0, dns[0].1]).to_string(),
    );
    Ok(Evidence {
        hosts,
        binding,
        active_backup: backup,
        blocked,
    })
}

async fn create(
    State(st): State<AppState>,
    a: Actor,
    Path(w): Path<String>,
    body: Result<Json<Policy>, axum::extract::rejection::JsonRejection>,
) -> Reply {
    platform(&st, &a).await?;
    let Json(p) = body.map_err(|_| bad("Invalid policy"))?;
    if !p.valid() {
        return Err(bad("Invalid dual-stack policy, threshold or cooldown"));
    }
    accounts::manage(st,a,w,"policy.manage",move|c,a,w|{
        eligible(c,w,a)?;
        let e=evidence(c,w,&a.name,&p,now())?;
        if e.blocked==Some("dns_stale_or_drift"){return Err(conflict())}
        if c.query_row("SELECT count(*) FROM ws_failover WHERE ws=?",[w],|r|r.get::<_,i64>(0))?>=64{return Err(conflict())}
        let id=uid();let mut state=Ledger::default();state.reset(e.blocked.unwrap_or("awaiting_dual_stack"));
        if c.execute("INSERT OR IGNORE INTO ws_failover(id,ws,owner,key_id,dns4,dns6,primary_id,backup_id,witness,settings,binding,state)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",params![id,w,a.name,p.key_id,p.dns4,p.dns6,p.primary,p.backup,p.witness,json!(p).to_string(),e.binding,json!(state).to_string()])?!=1{return Err(conflict())}
        audit(c,a,w,"failover.create",&id,"advisory_only")?;
        Ok(json!({"id":id,"status":state.status,"advisory_only":true}))
    }).await
}
async fn remove(
    State(st): State<AppState>,
    a: Actor,
    Path((w, id)): Path<(String, String)>,
) -> Reply {
    platform(&st, &a).await?;
    accounts::manage(st, a, w, "policy.manage", move |c, a, w| {
        eligible(c, w, a)?;
        if c.execute(
            "DELETE FROM ws_failover WHERE ws=? AND owner=? AND id=?",
            params![w, a.name, id],
        )? != 1
        {
            return Err(denied());
        }
        audit(c, a, w, "failover.remove", &id, "removed")?;
        Ok(json!({"removed":true}))
    })
    .await
}
async fn index(State(st): State<AppState>, a: Actor, Path(w): Path<String>) -> Reply {
    st.db.with_conn(move|c|{
        eligible(c,&w,&a)?;
        let mut items=vec![];
        let mut stmt=c.prepare("SELECT id,settings,binding,state FROM ws_failover WHERE ws=? AND owner=? ORDER BY id")?;
        let mut rows=stmt.query(params![w,a.name])?;
        let t=now();
        while let Some(r)=rows.next()?{
            let id:String=r.get(0)?;
            let config:Policy=serde_json::from_str(&r.get::<_,String>(1)?)?;
            let binding:String=r.get(2)?;
            let mut state:Ledger=serde_json::from_str(&r.get::<_,String>(3)?)?;
            match evidence(c,&w,&a.name,&config,t){
                Ok(e) if e.binding==binding=>{
                    state.validate(t,e.active_backup);
                    if let Some(blocked)=e.blocked{state.reset(blocked)}
                }
                _=>state.reset("authorization_or_identity_changed"),
            }
            items.push(json!({"id":id,"policy":config,"status":state.status,"completed_rounds":state.rounds,"last_round":state.last_round,
                "cooldown_until":state.cooldown_until,"recommendation":state.alert,"requires_approval":true}));
        }
        Ok(Json(json!({"items":items,"advisory_only":true})))
    }).await
}
fn classify(v: &Value, expected: IpAddr) -> Option<bool> {
    let records = v["records"].as_array()?;
    if records.len() != 1
        || records[0].as_str()?.parse::<IpAddr>().ok()? != expected
        || v["dns_status"] != "resolved"
        || v["port"] != 443
        || v["probe"] != "https"
        || v["family"] != if expected.is_ipv4() { "ipv4" } else { "ipv6" }
    {
        return None;
    }
    match (
        v["ok"].as_bool()?,
        v["verified"].as_bool(),
        v["http_status"].as_u64(),
    ) {
        (true, Some(true), Some(200..=399)) => Some(true),
        (true, Some(true), Some(500..=599)) => Some(false),
        (false, None, None)
            if matches!(
                v["error"].as_str(),
                Some("ConnectionRefusedError" | "TimeoutError")
            ) =>
        {
            Some(false)
        }
        _ => None,
    }
}
// Invoked only after revalidating the probe key and source/target in client_api.
pub(crate) fn observe(
    c: &Connection,
    kid: &str,
    owner: &str,
    src: &str,
    target: &str,
    family: u8,
    v: &Value,
) -> AppResult<()> {
    let Some((id, w, settings, binding, saved)) = c
        .query_row(
            "SELECT id,ws,settings,binding,state FROM ws_failover WHERE key_id=? AND owner=?",
            params![kid, owner],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(());
    };
    let t = now();
    let p: Policy = serde_json::from_str(&settings)?;
    let mut state: Ledger = serde_json::from_str(&saved)?;
    let mut event = None;
    match evidence(c, &w, owner, &p, t) {
        Ok(e) if binding == e.binding => {
            if src != e.hosts[2] || !(target == e.hosts[0] || target == e.hosts[1]) {
                return Ok(());
            }
            if let Some(reason) = e.blocked {
                state.reset(reason)
            } else {
                let index = usize::from(target == e.hosts[1]) * 2 + usize::from(family == 6);
                event = state.observe(
                    &p,
                    e.active_backup,
                    index,
                    classify(v, p.addresses()[index]),
                    t,
                );
            }
        }
        _ => state.reset("authorization_or_identity_changed"),
    }
    let tx = c.unchecked_transaction()?;
    tx.execute(
        "UPDATE ws_failover SET state=? WHERE id=?",
        params![json!(state).to_string(), id],
    )?;
    if let Some(action) = event {
        records::append(&tx, owner, &w, action, &id, "pending_review")?
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> Policy {
        Policy {
            dns4: "a".into(),
            dns6: "aaaa".into(),
            primary: "p".into(),
            backup: "b".into(),
            witness: "w".into(),
            key_id: "k".into(),
            primary_v4: "192.0.2.10".parse().unwrap(),
            primary_v6: "2001:db8::1".parse().unwrap(),
            backup_v4: "192.0.2.20".parse().unwrap(),
            backup_v6: "2001:db8::2".parse().unwrap(),
            threshold: 2,
            recovery_threshold: 3,
            cooldown_secs: 120,
        }
    }
    fn round(
        state: &mut Ledger,
        t: i64,
        backup: bool,
        observations: [bool; 4],
    ) -> Option<&'static str> {
        let mut output = None;
        for (i, value) in observations.into_iter().enumerate() {
            output = state
                .observe(&policy(), backup, i, Some(value), t)
                .or(output);
        }
        output
    }
    #[test]
    fn debounce_deduplicate_cooldown_and_recovery() {
        let mut s = Ledger::default();
        let fail = [false, false, true, true];
        assert!(round(&mut s, 100, false, fail).is_none());
        assert!(round(&mut s, 101, false, fail).is_none());
        assert_eq!(s.rounds, 1);
        assert_eq!(round(&mut s, 120, false, fail), Some("review_failover"));
        let mut s: Ledger = serde_json::from_value(json!(s)).unwrap();
        assert!(round(&mut s, 155, false, fail).is_none());
        assert_eq!(s.alert.as_deref(), Some("review_failover"));
        assert!(round(&mut s, 180, true, [true; 4]).is_none());
        assert_eq!(s.status, "cooldown");
        for t in [240, 260] {
            assert!(round(&mut s, t, true, [true; 4]).is_none());
        }
        assert_eq!(round(&mut s, 280, true, [true; 4]), Some("review_restore"));
        s.validate(401, true);
        assert!(s.alert.is_none());
        assert_eq!(s.status, "stale_probes");
    }
    #[test]
    fn oldest_observation_caps_freshness() {
        let mut state = Ledger::default();
        for (i, t) in [100, 130, 150, 200].into_iter().enumerate() {
            assert!(
                state
                    .observe(&policy(), false, i, Some(i >= 2), t)
                    .is_none()
            );
        }
        assert_eq!(state.rounds, 1);
        state.validate(221, false);
        assert_eq!(state.rounds, 0);
        assert_eq!(state.status, "stale_probes");
    }
    #[test]
    fn missing_stack_or_unverified_tls_cannot_trigger() {
        let mut s = Ledger::default();
        for t in [100, 130, 160] {
            for i in [0, 2, 3] {
                assert!(s.observe(&policy(), false, i, Some(i != 0), t).is_none());
            }
        }
        assert_eq!(s.rounds, 0);
        assert!(round(&mut s, 190, false, [true, false, true, true]).is_none());
        assert_eq!(s.status, "split_stack");
        let mut v = json!({"probe":"https","port":443,"ok":true,"verified":false,"http_status":200,"family":"ipv4","dns_status":"resolved","records":["192.0.2.10"]});
        let ip = policy().addresses()[0];
        assert_eq!(classify(&v, ip), None);
        v["verified"] = json!(true);
        assert_eq!(classify(&v, ip), Some(true));
        assert_eq!(classify(&v, policy().addresses()[2]), None);
        v["http_status"] = json!(503);
        assert_eq!(classify(&v, ip), Some(false));
        v["records"] = json!(["192.0.2.10", "192.0.2.20"]);
        assert_eq!(classify(&v, ip), None);
    }
    #[tokio::test]
    async fn integration_checks_key_scope_freshness_and_shared_topology() -> AppResult<()> {
        crate::db::Database::open_in_memory()?.with_conn(|c|{
            let p=policy();let w="personal";
            c.execute_batch(r#"
            INSERT INTO users(username,role,password) VALUES('fixture','admin','fixture');
            INSERT INTO client_keys(id,owner,name,digest,hint,scopes,expires) VALUES('k','fixture','Fixture','fixture','fixture','["network"]',unixepoch()+3600);
            INSERT INTO ws_cloud_accounts(ws,id,group_id,name,provider,region,encrypted,last_sync,status) VALUES('personal','cloud','default','DNS','cloudflare','','sealed',unixepoch(),'synced');
            INSERT INTO ws_resources(ws,id,group_id,kind,name,external_id,state) VALUES
                ('personal','a','default','cloud_dns','service.example.org','c-a','discovered'),
                ('personal','aaaa','default','cloud_dns','service.example.org','c-aaaa','discovered'),
                ('personal','db','default','database','db','db','active');
            INSERT INTO ws_cloud_items VALUES
                ('personal','cloud','a','a','{"type":"A","address":"192.0.2.10"}'),
                ('personal','cloud','aaaa','aaaa','{"type":"AAAA","address":"2001:db8::1"}');"#)?;
            for h in ["p","b","w"]{
                c.execute("INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at) VALUES(?1,?1,?1,'bob','password','','')",[h])?;
                c.execute("INSERT INTO known_hosts VALUES(?1,22,'ed25519',?1,'','')",[h])?;
                c.execute("INSERT INTO client_targets VALUES('k',?)",[h])?;
            }
            c.execute_batch("INSERT INTO ws_edges VALUES('personal','a','p','resolves_to',1),('personal','aaaa','p','resolves_to',1)")?;
            let t=now();
            let check=||evidence(c,w,"fixture",&p,t);
            assert_eq!(check()?.blocked,Some("witness_stale"));
            c.execute("INSERT INTO host_metrics(host_id,sampled_at,payload_json) VALUES('w',datetime(?,'unixepoch'),'{}')",[t])?;
            assert_eq!(check()?.blocked,None);
            c.execute("INSERT INTO ws_edges VALUES('personal','p','db','uses',1),('personal','b','db','uses',1)",[])?;
            assert_eq!(check()?.blocked,Some("dependency_conflict"));
            c.execute("DELETE FROM ws_edges WHERE target='db'",[])?;
            let binding=check()?.binding;
            c.execute("INSERT INTO ws_failover VALUES('policy','personal','fixture','k','a','aaaa','p','b','w',?,?,?,unixepoch())",
                params![json!(p).to_string(),binding,json!(Ledger::default()).to_string()])?;
            for (index,ip) in p.addresses().iter().enumerate(){
                let family=if index%2==0{4}else{6};
                let v=json!({"probe":"https","port":443,"ok":true,"verified":true,"http_status":if index<2{503}else{200},"family":format!("ipv{family}"),"dns_status":"resolved","records":[ip]});
                observe(c,"other","fixture","w","b",family,&v)?;
                observe(c,"k","fixture","w",if index<2{"p"}else{"b"},family,&v)?;
            }
            assert_eq!(c.query_row("SELECT json_extract(state,'$.rounds') FROM ws_failover",[],|r|r.get::<_,i64>(0))?,1);
            // Use the same clock as evidence(), even when the fixture crosses a second boundary.
            c.execute("UPDATE ws_cloud_accounts SET last_sync=?1-901",[t])?;
            assert_eq!(check()?.blocked,Some("dns_stale_or_drift"));
            c.execute("UPDATE client_keys SET revoked=unixepoch()",[])?;
            assert!(check().is_err());
            Ok(())
        }).await
    }
}
