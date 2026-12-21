//! Outbound-only. No subprocesses, shell, inbound listener or remote command protocol.
mod docker;
mod metrics;

use reqwest::{Url, blocking::Client, redirect::Policy, StatusCode};
use serde_json::json;
use std::{env,fs::{self,OpenOptions},io::{Read,Write},os::unix::fs::{OpenOptionsExt, MetadataExt},
    path::Path,thread::sleep,time::{Instant,Duration}};

const VERSION:&str=env!("CARGO_PKG_VERSION");
const STATE:&str="/var/lib/opslink-agent";
type Result<T> = std::result::Result<T,Box<dyn std::error::Error>>;
fn valid(s:&str)->bool {
    s.len()==52 && s.bytes().all(|b|b.is_ascii_uppercase()||(b'2'..=b'7').contains(&b))
}
fn endpoint(origin:&str)->Result<Url>{
    let mut u=Url::parse(origin)?;
    if u.scheme()!="https" || u.host_str().is_none() || !u.username().is_empty()
        || u.password().is_some() || u.query().is_some() || u.fragment().is_some() || u.path()!="/" {
        return Err("Expected an HTTPS origin".into());
    }
    u.set_path("/api/v1/agent/push");
    Ok(u)
}
fn identity(root:&Path, bootstrap:&str)->Result<String> {
    let path=root.join("identity");
    if !path.try_exists()? {
        if !valid(bootstrap){return Err("Panel registration required".into())}
        let mut entropy=[0u8;32];
        fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let token=data_encoding::BASE32_NOPAD.encode(&entropy);
        let mut file=OpenOptions::new().create_new(true).write(true).mode(0o600).open(&path)?;
        file.write_all(token.as_bytes())?;
        file.sync_all()?;
    }
    let m=path.symlink_metadata()?;
    if !m.is_file() || m.mode() & 0o077!=0 || m.nlink()!=1 || m.len()!=52 {return Err("Invalid agent volume".into())}
    let token=fs::read_to_string(path)?;
    if !valid(&token) {return Err("Invalid local identity".into())}
    Ok(token)
}
fn collect()->Result<serde_json::Value>{
    let begin=Instant::now();
    let mut sample=metrics::sample()?;
    sample.push_str(&docker::sample());
    if sample.len()>1024*1024 {return Err("Sample too large".into())}
    Ok(json!({"version":VERSION,"runtime":"rust-docker-v1","sample":sample,
              "collection_ms":begin.elapsed().as_millis() as u64}))
}
fn run()->Result<()>{
    let root=Path::new(STATE);
    match env::args().nth(1).as_deref() {
        Some("--version")=> {println!("OpsLink Agent {VERSION}");return Ok(())}
        Some("--healthcheck")=> {
            let age=fs::metadata(root.join("heartbeat"))?.modified()?.elapsed()?;
            if age.as_secs()>360 {return Err("No recent report".into())}
            return Ok(())
        }
        Some("--check-sample")=> {
            let data=collect()?;
            let sample=data["sample"].as_str().unwrap_or_default();
            if !sample.starts_with("===AEGIS_OS===")||!sample.contains("MemTotal:")||!sample.contains("===AEGIS_AGENT==="){return Err("incomplete".into())}
            println!("Sample OK ({} bytes)",sample.len());return Ok(())
        }
        Some(_)=>return Err("Unknown option".into()),
        None=>{}
    }
    let url=endpoint(&env::var("OPSLINK_URL")?)?;
    let reg=env::var("OPSLINK_REGISTRATION").unwrap_or_default();
    let token=identity(root,&reg)?;
    let client=Client::builder().redirect(Policy::none()).no_proxy()
        .timeout(Duration::from_secs(12)).connect_timeout(Duration::from_secs(5)).build()?;
    let mut backoff=2;
    let mut initial=!root.join("heartbeat").exists();
    loop {
        let report=(||->Result<u64>{
            let mut request=client.post(url.clone()).bearer_auth(&token).json(&collect()?);
            if initial && valid(&reg){request=request.header("X-OpsLink-Enrollment",&reg)}
            let res=request.send()?;
            if res.status()!=StatusCode::NO_CONTENT {
                eprintln!("Report rejected HTTP {}",res.status().as_u16());
                return Err("Rejected".into())
            }
            let delay=res.headers().get("X-OpsLink-Interval").and_then(|s|s.to_str().ok())
                .and_then(|s|s.parse::<u64>().ok()).unwrap_or(15).clamp(10,300);
            fs::write(root.join("heartbeat"),b"ok")?;
            initial=false;
            Ok(delay)
        })();
        sleep(Duration::from_secs(match report {
            Ok(delay)=>{backoff=2;delay}
            Err(_)=>{eprintln!("Collection or delivery failed");backoff=(backoff*2).min(60);backoff}
        }));
    }
}
fn main(){
    if run().is_err(){eprintln!("Check the panel deployment settings, volume and host mounts");std::process::exit(1)}
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn transport(){
        assert!(endpoint("http://example.org").is_err());
        assert!(endpoint("https://user@example.org").is_err());
        assert_eq!(endpoint("https://example.org").unwrap().path(),"/api/v1/agent/push");
    }
    #[test] fn enrollment(){
        let dir=env::temp_dir().join(format!("opslink-agent-{}",std::process::id()));
        fs::create_dir(&dir).unwrap();
        assert!(identity(&dir,"").is_err());
        let reg="A".repeat(52);
        let key=identity(&dir,&reg).unwrap();
        assert_ne!(key,reg);
        assert_eq!(identity(&dir,"").unwrap(),key);
        fs::remove_file(dir.join("identity")).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
