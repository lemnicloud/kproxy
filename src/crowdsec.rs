//! Operator-owned CrowdSec clients. Service policy contains no credentials.
//! Decision updates are immutable snapshots; no lock is held over network I/O.
use anyhow::{Context, Result, bail, ensure};
use arc_swap::ArcSwap;
use bytes::Bytes;
use clap::Args;
use futures_util::StreamExt;
use ipnet::IpNet;
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Semaphore;

#[derive(Args, Clone, Default)]
#[group(id = "crowdsec")]
pub struct Options {
    #[arg(long, env = "KPROXY_CROWDSEC_LAPI")]
    pub lapi: Option<String>,
    #[arg(long, env = "KPROXY_CROWDSEC_APPSEC")]
    pub appsec: Option<String>,
    #[arg(long, env = "KPROXY_CROWDSEC_KEY", hide_env_values = true)]
    pub key: Option<String>,
    #[arg(long, env = "KPROXY_CROWDSEC_POLL_SECONDS", default_value_t = 10)]
    pub poll_seconds: u64,
    #[arg(long, env = "KPROXY_APPSEC_CONCURRENCY", default_value_t = 64)]
    pub concurrency: usize,
}
#[derive(Clone)]
struct Entry {
    network: IpNet,
    expires: Instant,
}
#[derive(Default, Clone)]
struct Decisions {
    entries: HashMap<i64, Entry>,
    ips: HashMap<IpAddr, Instant>,
    ranges: HashMap<IpNet, Instant>,
    synced: Option<Instant>,
}
#[derive(Deserialize)]
struct Decision {
    id: i64,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    duration: String,
    #[serde(default, rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
struct Updates {
    #[serde(default)]
    new: Option<Vec<Decision>>,
    #[serde(default)]
    deleted: Option<Vec<Decision>>,
}
fn duration(raw: &str) -> Result<Duration> {
    let mut total = 0.0;
    let mut rest = raw;
    while !rest.is_empty() {
        let n = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .context("invalid decision duration")?;
        let value: f64 = rest[..n].parse()?;
        rest = &rest[n..];
        let (unit, scale) = ["ns", "us", "µs", "ms", "h", "m", "s"]
            .into_iter()
            .find_map(|u| {
                rest.starts_with(u).then_some((
                    u,
                    match u {
                        "h" => 3600.0,
                        "m" => 60.0,
                        "s" => 1.0,
                        "ms" => 0.001,
                        "us" | "µs" => 0.000001,
                        _ => 0.000000001,
                    },
                ))
            })
            .context("invalid duration unit")?;
        total += value * scale;
        rest = &rest[unit.len()..];
    }
    ensure!(total > 0.0 && total.is_finite(), "invalid duration");
    Ok(Duration::try_from_secs_f64(total)?)
}
impl Decisions {
    fn update(&self, updates: Updates, startup: bool, now: Instant) -> Result<Self> {
        let mut next = if startup {
            Self::default()
        } else {
            self.clone()
        };
        for d in updates.deleted.unwrap_or_default() {
            next.entries.remove(&d.id);
        }
        for d in updates.new.unwrap_or_default() {
            if d.kind != "ban" {
                continue;
            }
            ensure!(d.id > 0, "invalid decision ID");
            let network = match d.scope.to_ascii_lowercase().as_str() {
                "ip" => IpNet::from(d.value.parse::<IpAddr>()?.to_canonical()),
                "range" => {
                    let net = d.value.parse::<IpNet>()?.trunc();
                    if net.addr().is_ipv6()
                        && net.addr().to_canonical().is_ipv4()
                        && net.prefix_len() >= 96
                    {
                        IpNet::new(net.addr().to_canonical(), net.prefix_len() - 96)?
                    } else {
                        net
                    }
                }
                _ => continue,
            };
            let expires = now
                .checked_add(duration(&d.duration)?)
                .context("decision expiry overflow")?;
            next.entries.insert(d.id, Entry { network, expires });
        }
        next.entries.retain(|_, v| v.expires > now);
        next.ips.clear();
        next.ranges.clear();
        for entry in next.entries.values() {
            let table_exact = entry.network.prefix_len()
                == if entry.network.addr().is_ipv4() {
                    32
                } else {
                    128
                };
            if table_exact {
                next.ips
                    .entry(entry.network.addr())
                    .and_modify(|t| *t = (*t).max(entry.expires))
                    .or_insert(entry.expires);
            } else {
                next.ranges
                    .entry(entry.network)
                    .and_modify(|t| *t = (*t).max(entry.expires))
                    .or_insert(entry.expires);
            }
        }
        next.synced = Some(now);
        Ok(next)
    }
    fn banned(&self, ip: IpAddr, now: Instant) -> bool {
        let ip = ip.to_canonical();
        if self.ips.get(&ip).is_some_and(|t| *t > now) {
            return true;
        }
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        (0..=bits).any(|prefix| {
            self.ranges
                .get(&IpNet::new(ip, prefix).unwrap().trunc())
                .is_some_and(|t| *t > now)
        })
    }
}
pub struct CrowdSec {
    client: reqwest::Client,
    options: Options,
    decisions: ArcSwap<Decisions>,
    pub permits: Semaphore,
    pub blocked: AtomicU64,
    pub failures: AtomicU64,
}
impl CrowdSec {
    pub fn disabled() -> Self {
        Self::new(Options {
            poll_seconds: 10,
            concurrency: 64,
            ..Default::default()
        })
        .expect("default security configuration")
    }
    pub fn new(options: Options) -> Result<Self> {
        ensure!(
            (1..=300).contains(&options.poll_seconds),
            "CrowdSec poll interval must be 1..300 seconds"
        );
        ensure!(
            (1..=1024).contains(&options.concurrency),
            "AppSec concurrency must be 1..1024"
        );
        if options.lapi.is_some() || options.appsec.is_some() {
            let key = options
                .key
                .as_deref()
                .context("CrowdSec API key is required")?;
            ensure!(!key.trim().is_empty(), "CrowdSec API key is empty");
            let mut header = http::HeaderValue::from_str(key)?;
            header.set_sensitive(true);
        }
        for endpoint in [&options.lapi, &options.appsec].into_iter().flatten() {
            let url = url::Url::parse(endpoint)?;
            ensure!(
                matches!(url.scheme(), "http" | "https")
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "invalid CrowdSec endpoint"
            );
        }
        crate::tls::install_provider();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(1))
            .timeout(Duration::from_secs(5))
            .user_agent(concat!(
                "crowdsec-kproxy-bouncer/v",
                env!("CARGO_PKG_VERSION")
            ))
            .build()?;
        Ok(Self {
            client,
            permits: Semaphore::new(options.concurrency),
            options,
            decisions: ArcSwap::from_pointee(Decisions::default()),
            blocked: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        })
    }
    pub fn capabilities(&self) -> Vec<String> {
        let mut caps = Vec::new();
        if self.options.lapi.is_some() {
            caps.push("crowdsec_ip".into())
        }
        if self.options.appsec.is_some() {
            caps.push("appsec".into())
        }
        caps
    }
    fn key(&self) -> http::HeaderValue {
        let mut value = http::HeaderValue::from_str(self.options.key.as_deref().unwrap_or(""))
            .expect("validated API key");
        value.set_sensitive(true);
        value
    }
    pub fn decision(&self, ip: IpAddr) -> Option<bool> {
        self.options.lapi.as_ref()?;
        let cache = self.decisions.load();
        let now = Instant::now();
        if cache.banned(ip, now) {
            return Some(true);
        }
        cache
            .synced
            .filter(|t| {
                now.duration_since(*t) <= Duration::from_secs(self.options.poll_seconds * 3)
            })
            .map(|_| false)
    }
    async fn poll(&self, startup: bool) -> Result<()> {
        let endpoint = self.options.lapi.as_deref().context("LAPI disabled")?;
        let response = self
            .client
            .get(format!(
                "{}/v1/decisions/stream",
                endpoint.trim_end_matches('/')
            ))
            .query(&[("startup", startup)])
            .header("X-Api-Key", self.key())
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "LAPI rejected decision update"
        );
        let bytes = bounded_response(response, 32 * 1024 * 1024).await?;
        let updates: Updates = serde_json::from_slice(&bytes)?;
        let next = self
            .decisions
            .load()
            .update(updates, startup, Instant::now())?;
        self.decisions.store(Arc::new(next));
        Ok(())
    }
    pub async fn run(self: Arc<Self>, mut stop: tokio::sync::watch::Receiver<bool>) {
        if self.options.lapi.is_none() {
            let _ = stop.changed().await;
            return;
        }
        let mut startup = true;
        loop {
            tokio::select! {
                _=stop.changed()=>return,
                result=self.poll(startup)=>{
                    if result.is_ok(){startup=false} else {self.failures.fetch_add(1,Ordering::Relaxed);eprintln!("kproxy CrowdSec decision update failed");}
                }
            }
            tokio::select! {_=stop.changed()=>return,_=tokio::time::sleep(Duration::from_secs(self.options.poll_seconds))=>{}}
        }
    }
    pub async fn inspect(
        &self,
        header: &pingora::http::RequestHeader,
        ip: IpAddr,
        version: &str,
        body: Bytes,
        timeout_ms: u32,
    ) -> Result<bool> {
        let endpoint = self.options.appsec.as_deref().context("AppSec disabled")?;
        let mut headers = header.headers.clone();
        let nominated = headers
            .get_all("connection")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|v| v.trim().to_owned())
            .collect::<Vec<_>>();
        for name in nominated {
            headers.remove(name);
        }
        let remove = headers
            .keys()
            .filter(|n| {
                n.as_str().starts_with("x-crowdsec-")
                    || matches!(
                        n.as_str(),
                        "host"
                            | "connection"
                            | "transfer-encoding"
                            | "content-length"
                            | "upgrade"
                            | "te"
                            | "trailer"
                            | "keep-alive"
                            | "proxy-authorization"
                            | "proxy-connection"
                            | "expect"
                    )
            })
            .cloned()
            .collect::<Vec<_>>();
        for name in remove {
            headers.remove(name);
        }
        crate::proxy::coalesce_cookies(&mut headers)?;
        headers.insert("x-crowdsec-appsec-api-key", self.key());
        headers.insert("x-crowdsec-appsec-ip", ip.to_string().parse()?);
        headers.insert("x-crowdsec-appsec-verb", header.method.as_str().parse()?);
        headers.insert(
            "x-crowdsec-appsec-uri",
            header
                .uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/")
                .parse()?,
        );
        let host = header
            .headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .or_else(|| header.uri.authority().map(|a| a.as_str()))
            .unwrap_or("");
        headers.insert("x-crowdsec-appsec-host", host.parse()?);
        if let Some(ua) = header.headers.get("user-agent") {
            headers.insert("x-crowdsec-appsec-user-agent", ua.clone());
        }
        headers.insert(
            "x-crowdsec-appsec-http-version",
            match version {
                "HTTP/3.0" => "30",
                "HTTP/2.0" | "HTTP/2" => "20",
                "HTTP/1.0" => "10",
                _ => "11",
            }
            .parse()?,
        );
        let method = if body.is_empty() {
            reqwest::Method::GET
        } else {
            reqwest::Method::POST
        };
        tokio::time::timeout(Duration::from_millis(u64::from(timeout_ms)), async {
            let response = self
                .client
                .request(method, endpoint)
                .headers(headers)
                .body(body)
                .send()
                .await?;
            let status = response.status().as_u16();
            // A rule denial is final even when its challenge payload is large or
            // cannot be decoded. We do not render interactive challenge pages.
            if status == 403 {
                return Ok(false);
            }
            ensure!(status == 200, "AppSec inspection failed");
            let value: serde_json::Value =
                serde_json::from_slice(&bounded_response(response, 16384).await?)?;
            match value["action"].as_str() {
                Some("allow") => Ok(true),
                _ => bail!("unsupported AppSec response"),
            }
        })
        .await
        .context("AppSec timeout")?
    }
}
async fn bounded_response(response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let mut stream = response.bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            bytes.len() + chunk.len() <= limit,
            "CrowdSec response exceeds limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decisions_overlap_expire_and_delete_independently() {
        let now = Instant::now();
        let updates=serde_json::from_str(r#"{"new":[{"id":1,"scope":"Ip","value":"192.0.2.2","type":"ban","duration":"1h2m3.5s"},{"id":2,"scope":"Range","value":"192.0.2.0/24","type":"ban","duration":"1s"},{"id":3,"scope":"Range","value":"2001:db8::/32","type":"ban","duration":"10s"}]}"#).unwrap();
        let cache = Decisions::default().update(updates, true, now).unwrap();
        assert!(cache.banned("192.0.2.2".parse().unwrap(), now + Duration::from_secs(2)));
        assert!(!cache.banned("192.0.2.3".parse().unwrap(), now + Duration::from_secs(2)));
        assert!(cache.banned("2001:db8::1".parse().unwrap(), now));
        let deleted = serde_json::from_str(r#"{"deleted":[{"id":1}]}"#).unwrap();
        let cache = cache
            .update(deleted, false, now + Duration::from_secs(2))
            .unwrap();
        assert!(!cache.banned("192.0.2.2".parse().unwrap(), now + Duration::from_secs(2)));
        assert!(duration("NaNs").is_err());
        assert!(duration("-1s").is_err());
    }
    async fn appsec_server(
        status: u16,
        body: &str,
        delay: Duration,
    ) -> (String, tokio::task::JoinHandle<Vec<u8>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let body = body.to_owned();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            loop {
                let mut buffer = [0; 4096];
                let read = stream.read(&mut buffer).await.unwrap();
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&buffer[..read]);
                if let Some(end) = data.windows(4).position(|s| s == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..end]).to_lowercase();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.strip_prefix("content-length:")
                                .and_then(|n| n.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    if data.len() >= end + 4 + length {
                        break;
                    }
                }
            }
            tokio::time::sleep(delay).await;
            let response = format!(
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            data
        });
        (url, task)
    }
    #[tokio::test]
    async fn appsec_protocol_overwrites_metadata_and_preserves_body() {
        let (url, task) = appsec_server(200, r#"{"action":"allow"}"#, Duration::ZERO).await;
        let engine = CrowdSec::new(Options {
            appsec: Some(url),
            key: Some("test-bouncer-key".into()),
            poll_seconds: 10,
            concurrency: 1,
            ..Default::default()
        })
        .unwrap();
        let mut header =
            pingora::http::RequestHeader::build("POST", b"/login?raw=%2f", None).unwrap();
        header.insert_header("Host", "service.example.com").unwrap();
        header
            .insert_header("X-Crowdsec-Appsec-Ip", "6.6.6.6")
            .unwrap();
        header
            .insert_header("X-Crowdsec-Appsec-Api-Key", "forged")
            .unwrap();
        let payload = Bytes::from_static(b"exact=opaque%00&body=true");
        assert!(
            engine
                .inspect(
                    &header,
                    "192.0.2.7".parse().unwrap(),
                    "HTTP/2.0",
                    payload.clone(),
                    500
                )
                .await
                .unwrap()
        );
        let data = task.await.unwrap();
        let text = String::from_utf8_lossy(&data).to_lowercase();
        assert!(text.contains("x-crowdsec-appsec-ip: 192.0.2.7"));
        assert!(text.contains("x-crowdsec-appsec-http-version: 20"));
        assert!(text.contains("x-crowdsec-appsec-host: service.example.com"));
        assert!(text.contains("x-crowdsec-appsec-uri: /login?raw=%2f"));
        assert!(text.contains("x-crowdsec-appsec-api-key: test-bouncer-key"));
        assert!(!text.contains("forged") && !text.contains("6.6.6.6"));
        assert!(data.ends_with(&payload));
    }
    #[tokio::test]
    async fn appsec_errors_time_out_and_challenges_do_not_pass() {
        let mut header = pingora::http::RequestHeader::build("GET", b"/", None).unwrap();
        header.insert_header("Host", "service.example.com").unwrap();
        let large_challenge = format!(r#"{{"action":"challenge","body":"{}"}}"#, "x".repeat(20000));
        for (status, body, delay, timeout, denied) in [
            (403, r#"{"action":"challenge"}"#, Duration::ZERO, 500, true),
            (403, large_challenge.as_str(), Duration::ZERO, 500, true),
            (403, "", Duration::ZERO, 500, true),
            (401, "", Duration::ZERO, 500, false),
            (
                200,
                r#"{"action":"allow"}"#,
                Duration::from_millis(100),
                10,
                false,
            ),
            (200, r#"{"action":"surprise"}"#, Duration::ZERO, 500, false),
        ] {
            let (url, task) = appsec_server(status, body, delay).await;
            let engine = CrowdSec::new(Options {
                appsec: Some(url),
                key: Some("test-key".into()),
                poll_seconds: 10,
                concurrency: 1,
                ..Default::default()
            })
            .unwrap();
            let verdict = engine
                .inspect(
                    &header,
                    "192.0.2.7".parse().unwrap(),
                    "HTTP/1.1",
                    Bytes::new(),
                    timeout,
                )
                .await;
            if denied {
                assert!(!verdict.unwrap())
            } else {
                assert!(verdict.is_err())
            }
            task.abort();
        }
    }
}
