use aegis_ssh::{api::runs, config::Config, db::Database, state::AppState};
use rusqlite::Connection;
use tempfile::tempdir;

fn upgrade_fixture(c: &Connection) {
    c.execute_batch("CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT);
 INSERT INTO schema_migrations VALUES(8,'previous');
 -- v3 created audit_logs. v31 indexes its GitHub entries and must preserve
 -- even an old imported record with invalid details.
 CREATE TABLE audit_logs(
   id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, category TEXT NOT NULL,
   host_id TEXT, host_name TEXT, action TEXT NOT NULL, summary TEXT NOT NULL,
   status TEXT NOT NULL, details_json TEXT NOT NULL DEFAULT '{}'
 );
 INSERT INTO audit_logs(timestamp,category,action,summary,status,details_json)
 VALUES('0','github','import','historical','done','legacy');
 CREATE TABLE sessions(token_hash TEXT PRIMARY KEY);
 CREATE TABLE hosts(id TEXT PRIMARY KEY,hostname TEXT,port INTEGER,username TEXT,jump_host_id TEXT,name TEXT,tags TEXT DEFAULT '[]');
 CREATE TABLE host_metrics(id INTEGER PRIMARY KEY, host_id TEXT, sampled_at TEXT, cpu_percent REAL, mem_total_kb INTEGER, mem_used_percent REAL, disk_max_percent REAL, net_rx_bps REAL, net_tx_bps REAL, container_running INTEGER, payload_json TEXT);
 CREATE TABLE known_hosts(hostname TEXT,port INTEGER,algorithm TEXT,fingerprint TEXT);
 -- v6 job history is used to disambiguate renamed accounts in v32.
 CREATE TABLE jobs(
 id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, target TEXT NOT NULL, actor TEXT NOT NULL,
 started INTEGER NOT NULL DEFAULT(unixepoch()), finished INTEGER, status TEXT NOT NULL DEFAULT 'running',
 report TEXT NOT NULL DEFAULT ''
);
 CREATE TABLE users(username TEXT PRIMARY KEY,role TEXT,created_at TEXT);
 INSERT INTO users VALUES('owner','admin','0');
 CREATE TABLE ai_sessions(id TEXT PRIMARY KEY);
 INSERT INTO ai_sessions VALUES('session');
 CREATE TABLE ai_tasks(id TEXT PRIMARY KEY,session_id TEXT,actor TEXT,status TEXT,touched INTEGER,created INTEGER);
 CREATE UNIQUE INDEX one_pending ON ai_tasks(session_id) WHERE status='running';
 CREATE TABLE ai_action_proposals(id TEXT,host_id TEXT,provider_id TEXT,title TEXT,reason TEXT,action_kind TEXT,command TEXT,target_path TEXT,config_diff TEXT,new_file_content TEXT,risk_level TEXT,rollback_plan TEXT,status TEXT,exit_code INTEGER,output_log TEXT,created_at TEXT,decided_at TEXT,completed_at TEXT);
 INSERT INTO ai_action_proposals VALUES('a','h',NULL,'title','reason','shell_command','hello',NULL,NULL,NULL,'low','undo','pending',NULL,'','0',NULL,NULL);
 INSERT INTO ai_action_proposals SELECT 'b',host_id,provider_id,title,reason,action_kind,command,target_path,config_diff,new_file_content,risk_level,rollback_plan,'executing',NULL,'','0',NULL,NULL FROM ai_action_proposals WHERE id='a';").unwrap();
}
#[tokio::test]
async fn upgrades_v8_and_rolls_back_entire_migration_on_sql_failure() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("copy.db");
    {
        let c = Connection::open(&path).unwrap();
        upgrade_fixture(&c);
        c.execute_batch("CREATE TABLE ai_evidence(intentional_conflict INTEGER)")
            .unwrap();
    }
    assert!(Database::open(&path).is_err());
    {
        let c = Connection::open(&path).unwrap();
        assert_eq!(
            c.query_row("SELECT MAX(version) FROM schema_migrations", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            8
        );
        assert!(c.prepare("SELECT owner FROM ai_sessions").is_err());
        assert_eq!(
            c.query_row(
                "SELECT status FROM ai_action_proposals WHERE id='a'",
                [],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            "pending"
        );
        c.execute_batch("DROP TABLE ai_evidence").unwrap();
    }
    for _ in 0..2 {
        let db = Database::open(&path).unwrap();
        db.with_conn(|c|{
 assert_eq!(c.query_row("SELECT details_json FROM audit_logs WHERE id=1",[],|r|r.get::<_,String>(0))?,"legacy");
 assert!(c.prepare("SELECT id FROM github_plans").is_ok());
 assert_eq!(c.query_row("SELECT owner FROM ai_sessions",[],|r|r.get::<_,String>(0))?,"owner");
 assert_eq!(c.query_row("SELECT group_concat(status) FROM (SELECT status FROM ai_action_proposals ORDER BY id)",[],|r|r.get::<_,String>(0))?,"expired,unknown");
 assert_eq!(c.query_row("SELECT MAX(version) FROM schema_migrations",[],|r|r.get::<_,i64>(0))?,Database::VERSION);
 Ok(())
 }).await.unwrap();
    }
}
#[tokio::test]
async fn crash_recovery_never_replays_unknown_writes_or_delivers_expiry_twice() {
    let db = Database::open_in_memory().unwrap();
    db.with_conn(|c|{
 for (id,status) in [("unconfirmed","executing"),("late","waiting_approval"),("resume","verifying")]{
 c.execute("INSERT INTO ai_sessions(id,title,owner,created_at,updated_at) VALUES(?1,'test','owner','0','0')",[id])?;
 c.execute("INSERT INTO ai_tasks(id,session_id,user_message,provider,model,actor,status,payload,checkpoint) VALUES(?1,?1,'m','p','model','owner',?2,'encrypted','opaque')",[id,status])?;
 if id!="resume"{
 c.execute("INSERT INTO ai_action_proposals(id,task_id,host_id,title,reason,action_kind,command,risk_level,rollback_plan,status,created_at,expires) VALUES(?1,?1,'host','test','test','shell_command','example','high','plan',?2,'0',0)",[id,if id=="late"{"pending"}else{"executing"}])?;
 }}
 c.execute("INSERT INTO ai_action_executions(id,approval_id,status) VALUES('e','unconfirmed','executing')",[])?;Ok(())
 }).await.unwrap();
    let st = AppState::new(Config::from_env(), db);
    runs::recover(&st).await.unwrap();
    runs::recover(&st).await.unwrap();
    st.db.with_conn(|c|{
 assert_eq!(c.query_row("SELECT status FROM ai_tasks WHERE id='unconfirmed'",[],|r|r.get::<_,String>(0))?,"execution_unknown");
 assert_eq!(c.query_row("SELECT status FROM ai_action_executions WHERE id='e'",[],|r|r.get::<_,String>(0))?,"unknown");
 assert_eq!(c.query_row("SELECT count(*) FROM ai_event_outbox WHERE task_id IN ('late','resume')",[],|r|r.get::<_,i64>(0))?,2);
 assert_eq!(c.query_row("SELECT count(*) FROM ai_task_events WHERE event IN ('execution.unknown','approval.expired')",[],|r|r.get::<_,i64>(0))?,2);
 assert_eq!(c.query_row("SELECT count(*) FROM ai_event_outbox WHERE task_id='unconfirmed'",[],|r|r.get::<_,i64>(0))?,0);
 Ok(())
 }).await.unwrap()
}
