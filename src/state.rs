use crate::proto::{Route, Snapshot};
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwapOption;
use ipnet::IpNet;
use pingora::tls::{
    pkey::{PKey, Private},
    x509::X509,
};
use rustls::{crypto::ring::sign::any_supported_type, sign::CertifiedKey};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, atomic::AtomicUsize},
    time::Instant,
};

pub struct Certificate {
    pub names: Vec<String>,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    pub quic: Arc<CertifiedKey>,
}
pub struct Config {
    pub snapshot: Snapshot,
    pub certificates: Vec<Certificate>,
    pub trusted: Vec<IpNet>,
}
pub struct Upstream {
    pub active: AtomicUsize,
    pub failed: std::sync::Mutex<(u32, Option<Instant>)>,
}
impl Default for Upstream {
    fn default() -> Self {
        Self {
            active: AtomicUsize::new(0),
            failed: std::sync::Mutex::new((0, None)),
        }
    }
}
pub struct State {
    pub anubis: Option<Arc<crate::anubis::Anubis>>,
    pub crowdsec: Arc<crate::crowdsec::CrowdSec>,
    pub storage_clients: std::sync::Mutex<HashMap<String, tonic::transport::Channel>>,
    pub config: ArcSwapOption<Config>,
    pub challenge_client: std::sync::RwLock<Option<crate::control::ChallengeClient>>,
    pub upstreams: std::sync::Mutex<HashMap<String, Arc<Upstream>>>,
    pub requests: AtomicUsize,
    pub quic_ready: std::sync::atomic::AtomicBool,
    pub bridge_token: String,
    pub quic_port: u16,
}
impl State {
    pub fn new(token: String, quic_port: u16) -> Self {
        Self {
            anubis: None,
            crowdsec: Arc::new(crate::crowdsec::CrowdSec::disabled()),
            storage_clients: Default::default(),
            config: ArcSwapOption::empty(),
            challenge_client: std::sync::RwLock::new(None),
            upstreams: Default::default(),
            requests: AtomicUsize::new(0),
            quic_ready: std::sync::atomic::AtomicBool::new(false),
            bridge_token: token,
            quic_port,
        }
    }
    pub fn traffic_capabilities(&self) -> Vec<String> {
        let mut caps = self.crowdsec.capabilities();
        if self.anubis.is_some() {
            caps.push("anubis".into());
        }
        caps
    }
    pub fn apply(&self, snapshot: Snapshot) -> Result<()> {
        if snapshot.protocol_version != 1 || snapshot.revision.len() != 64 {
            bail!("incompatible snapshot")
        }
        let trusted = snapshot
            .trusted_proxy_cidrs
            .iter()
            .map(|s| s.parse())
            .collect::<std::result::Result<Vec<IpNet>, _>>()?;
        for header in &snapshot.client_ip_headers {
            http::HeaderName::from_bytes(header.as_bytes())?;
        }
        for r in &snapshot.routes {
            if r.anubis_enabled && (self.anubis.is_none() || r.response_status != 0) {
                bail!("Anubis unavailable or invalid route");
            }
            if let Some(p) = &r.traffic {
                if r.response_status != 0
                    || r.identity.as_ref().is_none_or(|i| i.service_id.is_empty())
                {
                    bail!("traffic policy requires a service route")
                }
                let caps = self.crowdsec.capabilities();
                if (p.crowdsec_ip && !caps.iter().any(|c| c == "crowdsec_ip"))
                    || (p.appsec && !caps.iter().any(|c| c == "appsec"))
                {
                    bail!("service traffic capability unavailable")
                }
                if !matches!(p.failure_action.as_str(), "allow" | "block")
                    || (p.appsec
                        && (!(1..=65536).contains(&p.body_limit_bytes)
                            || !(10..=5000).contains(&p.timeout_ms)
                            || !matches!(p.oversize_action.as_str(), "reject" | "headers_only")))
                {
                    bail!("invalid service traffic policy")
                }
            }
            if r.hosts.is_empty() {
                bail!("route has no host")
            }
            for h in &r.hosts {
                validate_host(h)?;
            }
            if !r.path.is_empty()
                && (!r.path.starts_with('/') || r.path.contains('?') || r.path.contains('#'))
            {
                bail!("invalid route path")
            }
            if !r.redirect_host.is_empty() {
                validate_host(&r.redirect_host)?;
                if r.redirect_host.contains('*') {
                    bail!("wildcard redirect")
                }
            }
            for u in &r.upstreams {
                validate_upstream(u)?;
            }
            if let Some(i) = &r.identity
                && i.logs_account_id
                    .parse::<u32>()
                    .map(|n| n.to_string())
                    .ok()
                    .as_ref()
                    != Some(&i.logs_account_id)
            {
                bail!("invalid log account")
            }
        }
        if !snapshot.storage_domain.is_empty() {
            validate_host(&snapshot.storage_domain)?;
        }
        let mut buckets = std::collections::HashSet::new();
        for bucket in &snapshot.storage_buckets {
            validate_host(&format!(
                "{}.{}",
                bucket.namespace_slug, snapshot.storage_domain
            ))?;
            if bucket.name.is_empty() || bucket.name.contains(['/', '\n', '\r']) {
                bail!("invalid bucket name")
            }
            let endpoint = if bucket.endpoint.contains("://") {
                bucket.endpoint.clone()
            } else {
                format!("http://{}", bucket.endpoint)
            };
            let u = url::Url::parse(&endpoint)?;
            let ip: IpAddr = u
                .host_str()
                .context("missing storage IP")?
                .trim_matches(['[', ']'])
                .parse()?;
            let private = match ip {
                IpAddr::V4(a) => a.is_private() || a.is_loopback(),
                IpAddr::V6(a) => a.is_unique_local() || a.is_loopback(),
            };
            if !private
                || !matches!(u.scheme(), "http" | "https")
                || !u.username().is_empty()
                || u.password().is_some()
                || u.path() != "/"
                || u.query().is_some()
                || u.fragment().is_some()
                || u.port_or_known_default().unwrap_or(0) == 0
            {
                bail!("invalid private storage endpoint")
            }
            if bucket.namespace_id.is_empty()
                || bucket.volume_id.is_empty()
                || bucket.runner_id.is_empty()
                || bucket.instance_id.is_empty()
                || bucket.edge_token.len() < 32
                || bucket
                    .logs_account_id
                    .parse::<u32>()
                    .map(|n| n.to_string())
                    .ok()
                    .as_ref()
                    != Some(&bucket.logs_account_id)
                || !buckets.insert((&bucket.namespace_slug, &bucket.name))
            {
                bail!("invalid storage identity")
            }
        }
        let mut certificates = Vec::new();
        for c in &snapshot.certificates {
            if c.names.is_empty() {
                bail!("certificate has no names")
            }
            let chain = X509::stack_from_pem(c.certificate_pem.as_bytes())?;
            let leaf = chain.first().context("empty certificate chain")?;
            let key = PKey::private_key_from_pem(c.private_key_pem.as_bytes())?;
            if !leaf.public_key()?.public_eq(&key) {
                bail!("certificate key mismatch")
            }
            let sans = leaf
                .subject_alt_names()
                .context("certificate lacks DNS names")?;
            for name in &c.names {
                validate_host(name)?;
                if !sans
                    .iter()
                    .filter_map(|s| s.dnsname())
                    .any(|san| host_matches(san, name) || san.eq_ignore_ascii_case(name))
                {
                    bail!("certificate does not cover assigned name")
                }
            }
            let certs = rustls_pemfile::certs(&mut c.certificate_pem.as_bytes())
                .collect::<std::io::Result<Vec<_>>>()?;
            let private = rustls_pemfile::private_key(&mut c.private_key_pem.as_bytes())?
                .context("missing private key")?;
            let quic = Arc::new(CertifiedKey::new(certs, any_supported_type(&private)?));
            quic.keys_match()?;
            certificates.push(Certificate {
                names: c.names.clone(),
                chain,
                key,
                quic,
            });
        }
        // Keep per-upstream counters across snapshots and in-flight requests. Drop removed entries.
        let addresses: std::collections::HashSet<_> = snapshot
            .routes
            .iter()
            .flat_map(|r| r.upstreams.iter().cloned())
            .collect();
        self.upstreams
            .lock()
            .unwrap()
            .retain(|u, _| addresses.contains(u));
        self.storage_clients.lock().unwrap().retain(|address, _| {
            snapshot
                .storage_buckets
                .iter()
                .any(|bucket| &bucket.endpoint == address)
        });
        self.config.store(Some(Arc::new(Config {
            snapshot,
            certificates,
            trusted,
        })));
        Ok(())
    }
    pub fn upstream(&self, address: &str) -> Arc<Upstream> {
        self.upstreams
            .lock()
            .unwrap()
            .entry(address.into())
            .or_default()
            .clone()
    }
}
impl Config {
    pub fn route(&self, host: &str, path: &str) -> Option<&Route> {
        self.snapshot.routes.iter().find(|r| {
            r.hosts.iter().any(|h| host_matches(h, host))
                && (r.path.is_empty()
                    || if r.exact {
                        path.eq_ignore_ascii_case(&r.path)
                    } else {
                        path.eq_ignore_ascii_case(&r.path)
                            || path
                                .get(..r.path.len())
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&r.path))
                                && path
                                    .get(r.path.len()..)
                                    .is_some_and(|tail| tail.starts_with('/'))
                    })
        })
    }
    pub fn certificate(&self, host: &str) -> Option<&Certificate> {
        self.certificates
            .iter()
            .find(|c| c.names.iter().any(|n| n.eq_ignore_ascii_case(host)))
            .or_else(|| {
                self.certificates
                    .iter()
                    .find(|c| c.names.iter().any(|n| host_matches(n, host)))
            })
    }
    pub fn client_ip(&self, peer: IpAddr, headers: &http::HeaderMap) -> IpAddr {
        if !self.trusted.iter().any(|n| n.contains(&peer)) {
            return peer;
        }
        let defaults = vec!["X-Forwarded-For".into()];
        let names = if self.snapshot.client_ip_headers.is_empty() {
            &defaults
        } else {
            &self.snapshot.client_ip_headers
        };
        for name in names {
            let values = headers.get_all(name);
            let chain: Vec<_> = values
                .iter()
                .filter_map(|h| h.to_str().ok())
                .flat_map(|s| s.split(','))
                .collect();
            // Walk from the nearest proxy backwards; never believe an untrusted prefix.
            let mut current = peer;
            for candidate in chain.into_iter().rev() {
                if !self.trusted.iter().any(|n| n.contains(&current)) {
                    break;
                };
                match candidate.trim().parse() {
                    Ok(ip) => current = ip,
                    Err(_) => return peer,
                }
            }
            if current != peer {
                return current;
            }
        }
        peer
    }
}
pub fn host_matches(pattern: &str, host: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        host.strip_suffix(suffix)
            .is_some_and(|p| p.ends_with('.') && p.len() > 1 && !p[..p.len() - 1].contains('.'))
    } else {
        pattern.eq_ignore_ascii_case(host)
    }
}
pub fn validate_host(host: &str) -> Result<()> {
    let h = host.strip_prefix("*.").unwrap_or(host);
    if h.is_empty()
        || h.len() > 253
        || h.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        bail!("invalid hostname")
    };
    Ok(())
}
fn validate_upstream(s: &str) -> Result<()> {
    let a: std::net::SocketAddr = s.parse().context("upstream must be an IP:port")?;
    if a.port() == 0 {
        bail!("invalid upstream port")
    };
    Ok(())
}

pub struct TlsMetadata(pub serde_json::Value);

#[derive(Clone)]
pub struct TlsResolver(pub Arc<State>);
impl std::fmt::Debug for TlsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KproxyTlsResolver")
    }
}
impl rustls::server::ResolvesServerCert for TlsResolver {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let config = self.0.config.load_full()?;
        Some(config.certificate(hello.server_name()?)?.quic.clone())
    }
}
#[async_trait::async_trait]
impl pingora::listeners::TlsAccept for TlsResolver {
    async fn handshake_complete_callback(
        &self,
        ssl: &pingora::tls::ssl::SslRef,
    ) -> Option<Arc<dyn std::any::Any + Send + Sync>> {
        let cipher = ssl
            .current_cipher()
            .map(|c| u16::from_be_bytes(c.protocol_id()))
            .unwrap_or(0);
        Some(Arc::new(TlsMetadata(
            serde_json::json!({"resumed":ssl.session_reused(),"version":match ssl.version_str(){"TLSv1.3"=>772,"TLSv1.2"=>771,_=>0},"cipher_suite":cipher,"proto":ssl.selected_alpn_protocol().map(|p|String::from_utf8_lossy(p).into_owned()).unwrap_or_default(),"server_name":ssl.servername(pingora::tls::ssl::NameType::HOST_NAME).unwrap_or("")}),
        )))
    }

    async fn certificate_callback(&self, ssl: &mut pingora::tls::ssl::SslRef) {
        let Some(config) = self.0.config.load_full() else {
            return;
        };
        let Some(host) = ssl.servername(pingora::tls::ssl::NameType::HOST_NAME) else {
            return;
        };
        let Some(cert) = config.certificate(host) else {
            return;
        };
        if pingora::tls::ext::ssl_use_certificate(ssl, &cert.chain[0]).is_err() {
            return;
        }
        if pingora::tls::ext::ssl_use_private_key(ssl, &cert.key).is_err() {
            return;
        }
        for intermediate in cert.chain.iter().skip(1) {
            let _ = ssl.add_chain_cert(intermediate.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state() -> State {
        State::new("test".into(), 443)
    }
    fn snapshot() -> Snapshot {
        Snapshot {
            protocol_version: 1,
            revision: "a".repeat(64),
            routes: vec![
                Route {
                    hosts: vec!["app.example.com".into()],
                    path: "/api".into(),
                    upstreams: vec!["127.0.0.1:3000".into()],
                    ..Default::default()
                },
                Route {
                    hosts: vec!["app.example.com".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }
    #[test]
    fn storage_routes_validate_private_endpoints_and_identity() {
        let state = state();
        let mut snap = snapshot();
        snap.storage_domain = "s3.example.com".into();
        snap.storage_buckets.push(crate::proto::StorageBucket {
            namespace_id: "ns".into(),
            namespace_slug: "tenant".into(),
            volume_id: "volume".into(),
            name: "path_style".into(),
            runner_id: "runner".into(),
            endpoint: "10.67.67.1:7444".into(),
            instance_id: "instance".into(),
            edge_token: "a".repeat(64),
            logs_account_id: "7".into(),
            ..Default::default()
        });
        state.apply(snap.clone()).unwrap();
        for endpoint in [
            "http://203.0.113.1:7444",
            "http://user@10.67.67.1:7444",
            "http://10.67.67.1:7444/path",
            "http://0.0.0.0:7444",
        ] {
            let mut bad = snap.clone();
            bad.storage_buckets[0].endpoint = endpoint.into();
            assert!(state.apply(bad).is_err());
        }
        let mut bad = snap.clone();
        bad.storage_buckets[0].logs_account_id = "07".into();
        assert!(state.apply(bad).is_err());
        snap.storage_buckets.push(snap.storage_buckets[0].clone());
        assert!(state.apply(snap).is_err());
        assert_eq!(
            state
                .config
                .load_full()
                .unwrap()
                .snapshot
                .storage_buckets
                .len(),
            1
        );
    }
    #[test]
    fn routes_use_segment_boundaries() {
        let state = state();
        state.apply(snapshot()).unwrap();
        let c = state.config.load_full().unwrap();
        assert_eq!(c.route("app.example.com", "/api/x").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/API/x").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/apiculture").unwrap().path, "");
        assert!(c.route("unknown.example.com", "/").is_none());
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(!host_matches("*.example.com", "a.b.example.com"));
    }
    #[test]
    fn invalid_update_keeps_last_snapshot() {
        let state = state();
        state.apply(snapshot()).unwrap();
        let mut next = snapshot();
        next.revision = "b".repeat(64);
        next.routes[0].upstreams = vec!["https://evil.example".into()];
        assert!(state.apply(next).is_err());
        assert_eq!(
            state.config.load_full().unwrap().snapshot.revision,
            "a".repeat(64)
        );
    }
    #[test]
    fn untrusted_client_cannot_spoof_ip() {
        let state = state();
        let mut s = snapshot();
        s.trusted_proxy_cidrs = vec!["10.0.0.0/8".into()];
        state.apply(s).unwrap();
        let c = state.config.load_full().unwrap();
        let mut h = http::HeaderMap::new();
        h.insert(
            "X-Forwarded-For",
            "6.6.6.6, 203.0.113.7, 10.0.0.2".parse().unwrap(),
        );
        assert_eq!(
            c.client_ip("192.0.2.5".parse().unwrap(), &h).to_string(),
            "192.0.2.5"
        );
        assert_eq!(
            c.client_ip("10.0.0.1".parse().unwrap(), &h).to_string(),
            "203.0.113.7"
        );
    }
    #[test]
    fn pages_are_real_html() {
        for page in [crate::proxy::not_found(), crate::proxy::unavailable()] {
            assert!(page.starts_with("<!doctype html>\n"));
            assert!(page.contains("<html lang=\"en\">"));
            assert!(!page.contains("\\n<html"));
        }
    }
}
