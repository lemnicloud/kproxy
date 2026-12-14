mod access_log;
mod activity;
mod anubis;
mod balance;
mod compression;
mod control;
mod crowdsec;
mod metrics;
mod ondemand;
mod pages;
mod proxy;
mod quic;
mod s3;
mod state;
mod tls;
pub mod storage_proto {
    tonic::include_proto!("angelcloud.storage.v1");
}
pub mod proto {
    tonic::include_proto!("angelcloud.edge.v1");
}

use clap::Parser;
use pingora::{listeners::tls::TlsSettings, proxy::http_proxy_service, server::Server};
use state::{State, TlsResolver};
use std::{net::SocketAddr, sync::Arc};

#[derive(Parser, Clone)]
#[command(version, about = "Angelcloud's stateless edge proxy")]
pub struct Options {
    #[arg(long, env = "KPROXY_BACKEND", default_value = "http://127.0.0.1:7443")]
    backend: String,
    #[arg(long, env = "KPROXY_ANUBIS_ADDRESS", default_value = "127.0.0.1:8923")]
    anubis_address: SocketAddr,
    #[command(flatten)]
    security: crowdsec::Options,
    #[arg(long, env = "KPROXY_EDGE_ID")]
    edge_id: String,
    #[arg(long, env = "KPROXY_TOKEN", hide_env_values = true)]
    token: String,
    #[arg(long, env = "KPROXY_CA_FILE")]
    ca_file: Option<String>,
    #[arg(long, env = "KPROXY_HTTP", default_value = "[::]:80")]
    http: SocketAddr,
    #[arg(long, env = "KPROXY_HTTPS", default_value = "[::]:443")]
    https: SocketAddr,
    #[arg(long, env = "KPROXY_QUIC", default_value = "[::]:443")]
    quic: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:9088")]
    bridge: SocketAddr,
    #[arg(long, default_value = "127.0.0.1:9090")]
    admin: SocketAddr,
}
fn socket_options(address: SocketAddr) -> pingora::listeners::TcpSocketOptions {
    let mut options = pingora::listeners::TcpSocketOptions::default();
    options.ipv6_only = address.is_ipv6().then_some(false);
    options
}

fn main() -> anyhow::Result<()> {
    let options = Options::parse();
    tls::install_provider();
    anyhow::ensure!(
        options.bridge.ip().is_loopback() && options.admin.ip().is_loopback(),
        "bridge and admin must listen on loopback"
    );
    anyhow::ensure!(
        options.token.len() >= 32,
        "edge token must contain at least 32 characters"
    );
    let mut token = [0u8; 32];
    openssl::rand::rand_bytes(&mut token)?;
    let token = token.iter().map(|b| format!("{b:02x}")).collect();
    let mut state = State::new(token, options.quic.port());
    state.crowdsec = Arc::new(crowdsec::CrowdSec::new(options.security.clone())?);
    state.anubis = Some(Arc::new(anubis::Anubis::new(options.anubis_address)?));
    let (log, writer) = access_log::AccessLog::start()?;
    state.access_log = Some(log);
    let state = Arc::new(state);
    let mut server = Server::new(None)?;
    if let Some(config) = Arc::get_mut(&mut server.configuration) {
        config.grace_period_seconds = Some(1);
        config.graceful_shutdown_timeout_seconds = Some(15);
    }
    server.bootstrap();
    let mut public = http_proxy_service(
        &server.configuration,
        proxy::Proxy {
            state: state.clone(),
            bridge_only: false,
        },
    );
    public.add_tcp_with_settings(&options.http.to_string(), socket_options(options.http));
    let mut tls = TlsSettings::with_callbacks(Box::new(TlsResolver(state.clone())))?;
    tls.enable_h2();
    tls.set_groups_list(tls::GROUPS).map_err(|e| {
        anyhow::anyhow!(
            "{} does not support post-quantum TLS groups ({e}); OpenSSL 3.5+ is required",
            openssl::version::version()
        )
    })?;
    eprintln!(
        "kproxy TLS: {}, key exchange {}",
        openssl::version::version(),
        tls::GROUPS
    );
    public.add_tls_with_settings(
        &options.https.to_string(),
        Some(socket_options(options.https)),
        tls,
    );
    server.add_service(public);
    let mut bridge = http_proxy_service(
        &server.configuration,
        proxy::Proxy {
            state: state.clone(),
            bridge_only: true,
        },
    );
    bridge.add_tcp(&options.bridge.to_string());
    server.add_service(bridge);
    server.add_service(pingora::services::background::background_service(
        "control",
        Background { state, options },
    ));
    // Wait until Pingora has drained request workers before draining stdout.
    server.run(Default::default());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while !writer.is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if writer.is_finished() {
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("access log writer failed"))?;
    } else {
        eprintln!("kproxy access log drain timed out");
    }
    Ok(())
}
struct Background {
    state: Arc<State>,
    options: Options,
}
#[async_trait::async_trait]
impl pingora::services::background::BackgroundService for Background {
    async fn start(&self, mut shutdown: pingora::server::ShutdownWatch) {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let idle = tokio::spawn(ondemand::monitor(self.state.clone(), rx.clone()));
        let control = tokio::spawn(control::run(
            self.state.clone(),
            self.options.clone(),
            rx.clone(),
        ));
        let quic = tokio::spawn(quic::run(
            self.state.clone(),
            self.options.clone(),
            rx.clone(),
        ));
        let crowdsec = tokio::spawn(self.state.crowdsec.clone().run(rx.clone()));
        let admin = tokio::spawn(admin(self.state.clone(), self.options.admin, rx));
        let _ = shutdown.changed().await;
        let _ = tx.send(true);
        let _ = tokio::join!(control, quic, admin, crowdsec, idle);
    }
}
async fn admin(
    state: Arc<State>,
    address: SocketAddr,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let listener = match tokio::net::TcpListener::bind(address).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("kproxy admin bind failed: {e}");
            return;
        }
    };
    loop {
        tokio::select! {
            _=stop.changed()=>return,
            accepted=listener.accept()=>{
                let Ok((socket,_))=accepted else {continue};
                tokio::spawn(admin_request(socket,state.clone()));
            }
        }
    }
}
async fn admin_request(mut socket: tokio::net::TcpStream, state: Arc<State>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = [0u8; 1024];
    let Ok(Ok(read)) =
        tokio::time::timeout(std::time::Duration::from_secs(2), socket.read(&mut buf)).await
    else {
        return;
    };
    let path = std::str::from_utf8(&buf[..read])
        .ok()
        .and_then(|s| s.split_whitespace().nth(1))
        .unwrap_or("");
    let config = state.config.load_full();
    let quic = state.quic_ready.load(std::sync::atomic::Ordering::Acquire);
    let ready = config.is_some() && quic;
    let requests = state.requests.load(std::sync::atomic::Ordering::Relaxed);
    let storage_buckets = config
        .as_ref()
        .map(|c| c.snapshot.storage_buckets.len())
        .unwrap_or(0);
    let storage_expires = config
        .as_ref()
        .map(|c| c.snapshot.storage_expires_unix_ms)
        .unwrap_or(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let storage_ready = storage_buckets > 0 && storage_expires > now;
    let (status,content_type,body)=match path {
  "/metrics"=>("200 OK","text/plain; version=0.0.4",metrics::render(&state,ready,quic,storage_ready)),
  "/"|"/readyz"=>(if ready{"200 OK"}else{"503 Service Unavailable"},"application/json",serde_json::json!({"ready":ready,"revision":config.as_ref().map(|c|&c.snapshot.revision),"http3":quic,"requests":requests,"traffic_capabilities":state.traffic_capabilities(),"security_blocked":state.crowdsec.blocked.load(std::sync::atomic::Ordering::Relaxed),"security_errors":state.crowdsec.failures.load(std::sync::atomic::Ordering::Relaxed),"storage_buckets":storage_buckets,"storage_ready":storage_ready,"storage_expires_unix_ms":storage_expires}).to_string()),
  "/healthz"=>("200 OK","application/json","{\"alive\":true}".into()),
  _=>("404 Not Found","text/plain","Not found\n".into()),
 };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = socket.write_all(response.as_bytes()).await;
}
