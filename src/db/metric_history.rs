//! Merge recent detail and the 30-day representative samples without reading
//! months of container payloads. All timestamps in the metric writer are UTC.
use super::{AppResult, Database};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, params};

// Both branches use covering (host_id,sampled_at) indexes. Prefer the raw
// record, which also has port/interface metadata, when both tiers contain it.
const SERIES: &str = "
    SELECT id,sampled_at,0 FROM host_metrics
    WHERE host_id=?1 AND sampled_at>=?2 AND sampled_at<=?3
    UNION ALL
    SELECT a.rowid,a.sampled_at,1 FROM metric_archive a
    WHERE a.host_id=?1 AND a.sampled_at>=?2 AND a.sampled_at<=?3
      AND NOT EXISTS (SELECT 1 FROM host_metrics m
                      WHERE m.host_id=?1 AND m.sampled_at=a.sampled_at)
    ORDER BY sampled_at";

struct Sample {
    id: i64,
    at: String,
    archived: bool,
}
impl Sample {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            at: row.get(1)?,
            archived: row.get(2)?,
        })
    }
}

fn select_samples(
    conn: &Connection,
    host: &str,
    since: &str,
    now: &str,
    limit: usize,
) -> rusqlite::Result<Vec<Sample>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut forward = conn.prepare_cached(&format!("{SERIES} ASC LIMIT ?4"))?;
    let mut rows = forward
        .query_map(params![host, since, now, limit + 1], Sample::from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() <= limit {
        return Ok(rows);
    }
    let last = conn
        .prepare_cached(&format!("{SERIES} DESC LIMIT 1"))?
        .query_row(params![host, since, now], Sample::from_row)?;
    if limit == 1 {
        return Ok(vec![last]);
    }
    // Seek by elapsed time, not row count. Otherwise a day of 20 s samples
    // would crowd the other 29 days out of the chart. Preserve both endpoints
    // and never invent points inside gaps.
    rows.truncate(1);
    if let (Ok(start), Ok(end)) = (
        DateTime::parse_from_rfc3339(&rows[0].at),
        DateTime::parse_from_rfc3339(&last.at),
    ) {
        let step = (end - start) / (limit as i32 - 1);
        for i in 1..(limit - 1) {
            let marker = (start + step * i as i32).to_rfc3339();
            if marker <= rows.last().unwrap().at {
                continue;
            }
            let point = forward.query_row(params![host, marker, now, 1], Sample::from_row)?;
            if point.at >= last.at {
                break;
            }
            rows.push(point);
        }
    }
    rows.push(last);
    Ok(rows)
}

impl Database {
    pub async fn list_host_metric_payloads_since(
        &self,
        host_id: String,
        since_rfc3339: String,
        limit: usize,
    ) -> AppResult<Vec<String>> {
        self.with_conn(move |conn| {
            let now = Utc::now().to_rfc3339();
            let samples = select_samples(conn, &host_id, &since_rfc3339, &now, limit.min(500))?;
            let mut raw = conn.prepare_cached(
                "SELECT payload_json FROM host_metrics WHERE id=?1 AND host_id=?2",
            )?;
            let mut archive = conn.prepare_cached(
                "SELECT payload_json FROM metric_archive WHERE rowid=?1 AND host_id=?2",
            )?;
            let mut out = Vec::with_capacity(samples.len());
            for sample in samples {
                let q = if sample.archived {
                    &mut archive
                } else {
                    &mut raw
                };
                out.push(q.query_row(params![sample.id, host_id], |r| r.get(0))?);
            }
            Ok(out)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v18_backfill_and_time_sampling_keep_the_entire_interval() {
        let c = Connection::open_in_memory().unwrap();
        Database::migrate(&c, 18).unwrap();
        c.execute_batch(
            "INSERT INTO hosts(id,name,hostname,username,auth_type,created_at,updated_at)
            VALUES('h','h','h','ops','password','0','0')",
        )
        .unwrap();
        let end = Utc::now().timestamp() / 1800 * 1800;
        let at = |seconds| {
            chrono::DateTime::from_timestamp(seconds, 0)
                .unwrap()
                .to_rfc3339()
        };
        let start = at(end - 29 * 86400);
        let seed = |t: i64| {
            c.execute(
                "INSERT INTO host_metrics(host_id,sampled_at,payload_json)
                VALUES('h',?1,json_object('host_id','h','sampled_at',?1,'containers',json('[]')))",
                [at(t)],
            )
            .unwrap();
        };
        for n in (1..=29).rev() {
            seed(end - n * 86400);
        }
        Database::configure_and_migrate(&c).unwrap();
        c.execute("DELETE FROM host_metrics", []).unwrap();
        for i in 1..=1000 {
            seed(end - 20000 + i * 20);
        }
        let series = select_samples(&c, "h", &start, &at(end), 16).unwrap();
        assert_eq!(series.len(), 16);
        assert_eq!(series[0].at, start);
        assert_eq!(series.last().unwrap().at, at(end));
        assert!(series.windows(2).all(|pair| pair[0].at < pair[1].at));
        assert_eq!(series.iter().filter(|v| v.archived).count(), 15);
        assert_eq!(
            select_samples(&c, "h", &start, &at(end), 1).unwrap()[0].at,
            at(end)
        );
    }
}

// Use the exact counters for complete buckets. Only boundary buckets and
// pre-v21 data without counters use the remaining raw/representative rows.
// Select rowids using covering indexes first. Reading JSON while traversing
// the time range would deserialize days of snapshots for a 120-row page.
const INDEXED_POINTS:&str="
    SELECT id AS key,sampled_at AS stamp,unixepoch(sampled_at)/1800*1800 AS bucket
    FROM host_metrics WHERE host_id=?1 AND sampled_at>=?2 AND sampled_at<=?3
    UNION ALL
    SELECT -a.rowid,a.sampled_at,a.bucket FROM metric_archive a
    WHERE a.host_id=?1 AND a.sampled_at>=?2 AND a.sampled_at<=?3
    AND NOT EXISTS (SELECT 1 FROM host_metrics m WHERE m.host_id=a.host_id AND m.sampled_at=a.sampled_at)
";
// A positive id references a raw row, a negative id an archive sample.
const PROJECTION:&str="
    SELECT id,sampled_at,cpu,ram,disk,rx,tx,containers,v.bucket,0 AS archived
    FROM selected k CROSS JOIN metric_values v ON v.id=k.key
    WHERE k.key>0 AND v.host_id=?1
    UNION ALL
    SELECT -a.rowid,a.sampled_at,json_extract(a.payload_json,'$.cpu_percent'),
        CASE WHEN json_extract(a.payload_json,'$.mem_total_kb')>0 THEN json_extract(a.payload_json,'$.mem_used_percent') END,
        (SELECT max(json_extract(d.value,'$.used_percent')) FROM json_each(a.payload_json,'$.disks') d
            WHERE d.type='object' AND json_extract(d.value,'$.filesystem') NOT IN ('devfs','procfs','sysfs','tmpfs','map')
            AND json_extract(d.value,'$.mount_point') NOT LIKE '/System/Volumes/%'),
        json_extract(a.payload_json,'$.net_rx_bps'),json_extract(a.payload_json,'$.net_tx_bps'),
        CASE WHEN json_extract(a.payload_json,'$.docker_available')=1 THEN
            (SELECT count(*) FROM json_each(a.payload_json,'$.containers') x WHERE x.type='object' AND json_extract(x.value,'$.state')='running')
        END,a.bucket,1 FROM selected k CROSS JOIN metric_archive a ON a.rowid=-k.key
    WHERE k.key<0 AND a.host_id=?1 AND json_valid(a.payload_json)
";
const METRICS: [&str; 6] = ["cpu", "ram", "disk", "rx", "tx", "containers"];

impl Database {
    pub(crate) async fn metric_page(
        &self,
        host: String,
        start: String,
        end: String,
        before: String,
        id: i64,
        limit: usize,
    ) -> AppResult<serde_json::Value> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use serde_json::{Value, json};
        self.with_conn(move |c|{
            let mut q=c.prepare_cached(&format!("WITH selected AS MATERIALIZED (
                 SELECT key FROM ({INDEXED_POINTS}) WHERE (stamp,key)<(?4,?5)
                 ORDER BY stamp DESC,key DESC LIMIT ?6
              ) SELECT * FROM ({PROJECTION}) ORDER BY sampled_at DESC,id DESC"))?;
            let mut rows=q.query(params![host,start,end,before,id,limit+1])?;
            let mut items=Vec::new();
            let mut last=(String::new(),0i64);
            let mut cursor=None;
            while let Some(r)=rows.next()? {
                if items.len()==limit {
                    cursor=Some(URL_SAFE_NO_PAD.encode(serde_json::to_vec(&(&host,&start,&end,&last.0,last.1))?));
                    break;
                }
                last=(r.get(1)?,r.get(0)?);
                let mut item=json!({"sampled_at":last.0,"source":if r.get::<_,bool>(9)?{"archive"}else{"raw"}});
                for (n,m) in METRICS.iter().enumerate(){
                    item[*m]=if *m=="containers" {json!(r.get::<_,Option<i64>>(n+2)?)}else{json!(r.get::<_,Option<f64>>(n+2)?)};
                }
                items.push(item);
            }
            let counters=METRICS.iter().map(|m|format!("min({m}),max({m}),sum({m}),count({m})")).collect::<Vec<_>>().join(",");
            let full=METRICS.iter().map(|m|format!("min({m}_min),max({m}_max),sum({m}_sum),sum({m}_n)")).collect::<Vec<_>>().join(",");
            let mut q=c.prepare_cached(&format!("WITH full_buckets AS MATERIALIZED (
                SELECT * FROM metric_rollups WHERE host_id=?1 AND bucket BETWEEN unixepoch(?2)/1800*1800 AND unixepoch(?3)/1800*1800
                 AND first_at>=?2 AND last_at<=?3
             ), selected AS MATERIALIZED (
                SELECT key FROM ({INDEXED_POINTS}) v WHERE NOT EXISTS(SELECT 1 FROM full_buckets r WHERE r.bucket=v.bucket)
             ), partial AS ({PROJECTION})
             SELECT {full},0 FROM full_buckets
             UNION ALL SELECT {counters},sum(archived) FROM partial"))?;
            let mut rows=q.query(params![host,start,end])?;
            let mut stats=[(None::<f64>,None::<f64>,0f64,0i64);6];
            let mut representative=0;
            while let Some(r)=rows.next()? {
                for (i,(min,max,total,count)) in stats.iter_mut().enumerate(){
                    if let Some(v)=r.get::<_,Option<f64>>(4*i)?{*min=Some(min.unwrap_or(v).min(v))}
                    if let Some(v)=r.get::<_,Option<f64>>(4*i+1)?{*max=Some(max.unwrap_or(v).max(v))}
                    *total+=r.get::<_,Option<f64>>(4*i+2)?.unwrap_or_default();
                    *count+=r.get::<_,Option<i64>>(4*i+3)?.unwrap_or_default();
                }
                representative+=r.get::<_,Option<i64>>(24)?.unwrap_or_default();
            }
            let mut aggregates=Value::Object(Default::default());
            for (m,(min,max,total,count)) in METRICS.iter().zip(stats) {
                aggregates[*m]=json!({"min":min,"max":max,"avg":(count>0).then(||total/count as f64),"count":count});
            }
            let latest:Option<String>=c.prepare_cached("SELECT max(at) FROM (
                SELECT max(sampled_at) AS at FROM host_metrics WHERE host_id=?1
                UNION ALL SELECT max(sampled_at) FROM metric_archive WHERE host_id=?1
            )")?.query_row([&host], |r|r.get(0))?;
            Ok(json!({"sampled_at":latest,"items":items,"aggregates":aggregates,"next_cursor":cursor,"from":start,"to":end,"representative_samples":representative}))
        }).await
    }
}
