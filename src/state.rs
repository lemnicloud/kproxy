use crate::proto::{PageSite, Route, Snapshot, StorageBucket};
use anyhow::{Context, Result, bail};
use arc_swap::ArcSwapOption;
use ipnet::IpNet;
use pingora::tls::{
    pkey::{PKey, Private},
    x509::X509,
};
use rustls::{crypto::aws_lc_rs::sign::any_supported_type, sign::CertifiedKey};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, atomic::AtomicUsize},
};

/// Bytes all S3 control bodies may hold at once: 64 MiB.
pub const CONTROL_BUDGET: usize = 64 << 20;

/// A parsed certificate and key, shared by every snapshot entry with the same hash.
pub struct Material {
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    pub quic: Arc<CertifiedKey>,
    sans: Vec<String>,
}
pub struct Certificate {
    pub names: Vec<String>,
    pub material: Arc<Material>,
}
pub struct Config {
    pub snapshot: Snapshot,
    pub certificates: Vec<Certificate>,
    pub trusted: Vec<IpNet>,
    /// Route indexes by exact lowercase host, and by the suffix after `*.`, in snapshot order.
    exact_routes: HashMap<String, Vec<usize>>,
    wildcard_routes: HashMap<String, Vec<usize>>,
    /// The first certificate for each exact name, and for each wildcard suffix.
    exact_certificates: HashMap<String, usize>,
    wildcard_certificates: HashMap<String, usize>,
    /// Page sites by full lowercase host: the default host and every custom hostname.
    pages: HashMap<String, PageSite>,
    /// Custom hostname to its domain record id, for the HTTPS readiness probe.
    page_domains: HashMap<String, String>,
    /// The S3 bucket of each volume a page serves.
    buckets_by_volume: HashMap<String, usize>,
    buckets_by_slug: HashMap<String, HashMap<String, usize>>,
    buckets_by_namespace: HashMap<String, HashMap<String, usize>>,
    pools: Vec<Arc<crate::balance::Pool>>,
}
pub struct State {
    pub services: crate::ondemand::Services,
    pub anubis: Option<Arc<crate::anubis::Anubis>>,
    pub crowdsec: Arc<crate::crowdsec::CrowdSec>,
    pub storage_clients: std::sync::Mutex<HashMap<String, tonic::transport::Channel>>,
    pub config: ArcSwapOption<Config>,
    pub challenge_client: std::sync::RwLock<Option<crate::control::ChallengeClient>>,

    pub requests: AtomicUsize,
    pub metrics: Arc<crate::metrics::Metrics>,
    pub access_log: Option<crate::access_log::AccessLog>,
    pub quic_ready: std::sync::atomic::AtomicBool,
    pub bridge_token: String,
    pub quic_port: u16,
    /// Certificates by the hash protocol 2 names them by, kept while a snapshot uses them.
    pub materials: std::sync::Mutex<HashMap<String, Arc<Material>>>,
    /// Bytes all S3 delete-many and multipart-complete requests may buffer at once (K4).
    pub control_budget: Arc<tokio::sync::Semaphore>,
}
impl State {
    pub fn new(token: String, quic_port: u16) -> Self {
        Self {
            services: Default::default(),
            anubis: None,
            crowdsec: Arc::new(crate::crowdsec::CrowdSec::disabled()),
            storage_clients: Default::default(),
            config: ArcSwapOption::empty(),
            challenge_client: std::sync::RwLock::new(None),

            requests: AtomicUsize::new(0),
            metrics: Arc::default(),
            access_log: None,
            quic_ready: std::sync::atomic::AtomicBool::new(false),
            bridge_token: token,
            quic_port,
            materials: Default::default(),
            control_budget: Arc::new(tokio::sync::Semaphore::new(CONTROL_BUDGET)),
        }
    }
    pub fn traffic_capabilities(&self) -> Vec<String> {
        let mut caps = self.crowdsec.capabilities();
        caps.push("ondemand_wake".into());
        if self.anubis.is_some() {
            caps.push("anubis".into());
        }
        caps
    }
    /// Hashes the snapshot names whose certificate this edge doesn't hold yet.
    pub fn missing_certificates(&self, snapshot: &Snapshot) -> Vec<String> {
        let materials = self.materials.lock().unwrap();
        let mut missing: Vec<String> = snapshot
            .certificates
            .iter()
            .filter(|c| c.certificate_pem.is_empty() && !materials.contains_key(&c.sha256))
            .map(|c| c.sha256.clone())
            .collect();
        missing.sort();
        missing.dedup();
        missing
    }
    /// Parses fetched certificates into the cache. One that fails to parse is left out, and
    /// its names are reported as skipped when the snapshot applies.
    pub fn store_certificates(&self, fetched: Vec<crate::proto::Certificate>) {
        let mut materials = self.materials.lock().unwrap();
        for c in fetched {
            if c.sha256.len() != 64 || materials.contains_key(&c.sha256) {
                continue;
            }
            match parse_material(&c.certificate_pem, &c.private_key_pem) {
                Ok(m) => {
                    materials.insert(c.sha256, Arc::new(m));
                }
                Err(err) => eprintln!("kproxy skipped a certificate for {:?}: {err}", c.names),
            }
        }
    }
    /// Applies a snapshot. A certificate that is missing or fails its checks is skipped,
    /// not the snapshot; the names of skipped certificates are returned for the report.
    pub fn apply(&self, snapshot: Snapshot) -> Result<Vec<String>> {
        if !matches!(snapshot.protocol_version, 1 | 2) || snapshot.revision.len() != 64 {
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
        let mut bucket_volumes = std::collections::HashSet::new();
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
                || !bucket_volumes.insert(&bucket.volume_id)
            {
                bail!("invalid storage identity")
            }
        }
        if snapshot.pages_domain.is_empty() {
            if !snapshot.page_sites.is_empty() {
                bail!("page sites without a pages domain")
            }
        } else {
            validate_host(&snapshot.pages_domain)?;
            if !snapshot.storage_domain.is_empty()
                && nested(&snapshot.pages_domain, &snapshot.storage_domain)
            {
                bail!("pages domain nests with the storage domain")
            }
        }
        let mut page_hosts = HashSet::new();
        let route_hosts: HashSet<&str> = snapshot
            .routes
            .iter()
            .flat_map(|r| r.hosts.iter().map(String::as_str))
            .collect();
        for site in &snapshot.page_sites {
            if site.page_id.is_empty() || site.namespace_id.is_empty() || site.volume_id.is_empty()
            {
                bail!("invalid page identity")
            }
            validate_label(&site.page_name)?;
            validate_label(&site.namespace_slug)?;
            if site
                .logs_account_id
                .parse::<u32>()
                .map(|n| n.to_string())
                .ok()
                .as_ref()
                != Some(&site.logs_account_id)
            {
                bail!("invalid page log account")
            }
            let host = format!(
                "{}.{}.{}",
                site.page_name, site.namespace_slug, snapshot.pages_domain
            )
            .to_ascii_lowercase();
            validate_host(&host)?;
            if !page_hosts.insert(host.clone()) {
                bail!("duplicate page host")
            }
            if route_hosts.contains(host.as_str()) {
                bail!("page host collides with a route")
            }
            let mut custom = HashSet::new();
            for domain in &site.domains {
                if domain.domain_id.is_empty() {
                    bail!("page domain without an id")
                }
                if domain.hostname.contains('*') {
                    bail!("wildcard page domain")
                }
                let hostname = domain.hostname.to_ascii_lowercase();
                validate_host(&hostname)?;
                if !snapshot.storage_domain.is_empty()
                    && (hostname == snapshot.storage_domain
                        || hostname.ends_with(&format!(".{}", snapshot.storage_domain)))
                {
                    bail!("page domain on the storage host")
                }
                if !page_hosts.insert(hostname.clone()) {
                    bail!("duplicate page host")
                }
                if route_hosts.contains(hostname.as_str()) {
                    bail!("page domain collides with a route")
                }
                custom.insert(hostname);
            }
            if !valid_page_root(&site.root) {
                bail!("invalid page root")
            }
            if !site.redirect_host.is_empty() {
                let redirect = site.redirect_host.to_ascii_lowercase();
                validate_host(&redirect)?;
                if !custom.contains(&redirect) {
                    bail!("page redirect is not one of its domains")
                }
            }
        }
        let mut certificates = Vec::new();
        let mut skipped = Vec::new();
        let mut used = std::collections::HashSet::new();
        for c in &snapshot.certificates {
            if c.names.is_empty() {
                continue;
            }
            let material = if c.certificate_pem.is_empty() {
                // Protocol 2: fetched by hash before this snapshot applied.
                used.insert(c.sha256.clone());
                self.materials.lock().unwrap().get(&c.sha256).cloned()
            } else {
                parse_material(&c.certificate_pem, &c.private_key_pem)
                    .map(Arc::new)
                    .ok()
            };
            let covered = material.as_ref().is_some_and(|m| {
                c.names.iter().all(|name| {
                    validate_host(name).is_ok()
                        && m.sans
                            .iter()
                            .any(|san| host_matches(san, name) || san.eq_ignore_ascii_case(name))
                })
            });
            match material {
                Some(material) if covered => certificates.push(Certificate {
                    names: c.names.iter().map(|n| n.to_ascii_lowercase()).collect(),
                    material,
                }),
                _ => skipped.extend(c.names.iter().cloned()),
            }
        }
        self.materials
            .lock()
            .unwrap()
            .retain(|hash, _| used.contains(hash));
        let endpoints: HashSet<_> = snapshot
            .storage_buckets
            .iter()
            .map(|b| b.endpoint.as_str())
            .collect();
        self.storage_clients
            .lock()
            .unwrap()
            .retain(|address, _| endpoints.contains(address.as_str()));
        let previous = self.config.load_full();
        let pools = crate::balance::pools(
            &snapshot.routes,
            previous.as_ref().map_or(&[], |c| c.pools.as_slice()),
        );
        let config = Arc::new(Config::new(snapshot, certificates, trusted, pools));
        self.config.store(Some(config.clone()));
        self.services.apply(&config.snapshot);
        Ok(skipped)
    }
}
/// The part of a host a one-label wildcard covers: `b.c` for `a.b.c`.
fn wildcard_suffix(host: &str) -> Option<&str> {
    let (label, rest) = host.split_once('.')?;
    (!label.is_empty() && !rest.is_empty()).then_some(rest)
}
impl Config {
    fn new(
        snapshot: Snapshot,
        certificates: Vec<Certificate>,
        trusted: Vec<IpNet>,
        pools: Vec<Arc<crate::balance::Pool>>,
    ) -> Self {
        let mut exact_routes: HashMap<String, Vec<usize>> = HashMap::new();
        let mut wildcard_routes: HashMap<String, Vec<usize>> = HashMap::new();
        for (i, r) in snapshot.routes.iter().enumerate() {
            for h in &r.hosts {
                let h = h.to_ascii_lowercase();
                let list = match h.strip_prefix("*.") {
                    Some(suffix) => wildcard_routes.entry(suffix.to_string()).or_default(),
                    None => exact_routes.entry(h).or_default(),
                };
                if list.last() != Some(&i) {
                    list.push(i);
                }
            }
        }
        let mut exact_certificates = HashMap::new();
        let mut wildcard_certificates = HashMap::new();
        for (i, c) in certificates.iter().enumerate() {
            for n in &c.names {
                match n.strip_prefix("*.") {
                    Some(suffix) => {
                        wildcard_certificates.entry(suffix.to_string()).or_insert(i);
                    }
                    None => {
                        exact_certificates.entry(n.clone()).or_insert(i);
                    }
                }
            }
        }
        let mut pages = HashMap::new();
        let mut page_domains = HashMap::new();
        for site in &snapshot.page_sites {
            let host = format!(
                "{}.{}.{}",
                site.page_name, site.namespace_slug, snapshot.pages_domain
            )
            .to_ascii_lowercase();
            pages.insert(host, site.clone());
            for domain in &site.domains {
                let hostname = domain.hostname.to_ascii_lowercase();
                page_domains.insert(hostname.clone(), domain.domain_id.clone());
                pages.insert(hostname, site.clone());
            }
        }
        let mut buckets_by_volume = HashMap::new();
        let mut buckets_by_slug = HashMap::new();
        let mut buckets_by_namespace = HashMap::new();
        for (i, bucket) in snapshot.storage_buckets.iter().enumerate() {
            buckets_by_volume.insert(bucket.volume_id.clone(), i);
            buckets_by_slug
                .entry(bucket.namespace_slug.clone())
                .or_insert_with(HashMap::new)
                .insert(bucket.name.clone(), i);
            buckets_by_namespace
                .entry(bucket.namespace_id.clone())
                .or_insert_with(HashMap::new)
                .entry(bucket.name.clone())
                .or_insert(i);
        }
        Self {
            snapshot,
            certificates,
            trusted,
            exact_routes,
            wildcard_routes,
            exact_certificates,
            wildcard_certificates,
            pages,
            page_domains,
            buckets_by_volume,
            buckets_by_slug,
            buckets_by_namespace,
            pools,
        }
    }
    /// page_default_host is a page's own address: `<page>.<namespace slug>.<pages domain>`.
    pub fn page_default_host(&self, site: &PageSite) -> String {
        format!(
            "{}.{}.{}",
            site.page_name, site.namespace_slug, self.snapshot.pages_domain
        )
        .to_ascii_lowercase()
    }
    /// page_domain is the domain record id when host is one of a page's custom hostnames.
    pub fn page_domain(&self, host: &str) -> Option<&str> {
        self.page_domains
            .get(&host.to_ascii_lowercase())
            .map(String::as_str)
    }
    pub fn page(&self, host: &str) -> Option<&PageSite> {
        self.pages.get(&host.to_ascii_lowercase())
    }
    pub fn bucket_for_volume(&self, volume_id: &str) -> Option<&StorageBucket> {
        self.snapshot
            .storage_buckets
            .get(*self.buckets_by_volume.get(volume_id)?)
    }
    pub fn bucket(&self, slug: &str, name: &str) -> Option<&StorageBucket> {
        self.snapshot
            .storage_buckets
            .get(*self.buckets_by_slug.get(slug)?.get(name)?)
    }
    pub fn copy_source(&self, namespace: &str, name: &str) -> Option<&StorageBucket> {
        self.snapshot
            .storage_buckets
            .get(*self.buckets_by_namespace.get(namespace)?.get(name)?)
    }
    #[cfg(test)]
    pub fn route(&self, host: &str, path: &str) -> Option<&Route> {
        self.route_with_pool(host, path).map(|(r, _)| r)
    }
    pub fn route_with_pool(
        &self,
        host: &str,
        path: &str,
    ) -> Option<(&Route, &Arc<crate::balance::Pool>)> {
        let host = host.to_ascii_lowercase();
        let exact = self
            .exact_routes
            .get(&host)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let wildcard = wildcard_suffix(&host)
            .and_then(|suffix| self.wildcard_routes.get(suffix))
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        // Both lists are in snapshot order; merge them so the first matching route wins, as before.
        let (mut a, mut b) = (0, 0);
        std::iter::from_fn(|| {
            let next = match (exact.get(a), wildcard.get(b)) {
                (Some(x), Some(y)) if x == y => {
                    a += 1;
                    b += 1;
                    *x
                }
                (Some(x), Some(y)) if x < y => {
                    a += 1;
                    *x
                }
                (_, Some(y)) => {
                    b += 1;
                    *y
                }
                (Some(x), None) => {
                    a += 1;
                    *x
                }
                (None, None) => return None,
            };
            Some((&self.snapshot.routes[next], &self.pools[next]))
        })
        .find(|(r, _)| {
            r.path.is_empty()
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
                }
        })
    }
    pub fn certificate(&self, host: &str) -> Option<&Certificate> {
        let host = host.to_ascii_lowercase();
        self.exact_certificates
            .get(&host)
            .or_else(|| {
                wildcard_suffix(&host).and_then(|suffix| self.wildcard_certificates.get(suffix))
            })
            .map(|&i| &self.certificates[i])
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
/// Whether a name (possibly a one-label wildcard) covers a host, ignoring case.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    if let Some(suffix) = pattern.strip_prefix("*.") {
        wildcard_suffix(&host) == Some(suffix)
    } else {
        pattern == host
    }
}

/// Parses and checks a PEM chain and key the way the TLS stacks will load them.
fn parse_material(certificate_pem: &str, private_key_pem: &str) -> Result<Material> {
    let chain = X509::stack_from_pem(certificate_pem.as_bytes())?;
    let leaf = chain.first().context("empty certificate chain")?;
    let key = PKey::private_key_from_pem(private_key_pem.as_bytes())?;
    if !leaf.public_key()?.public_eq(&key) {
        bail!("certificate key mismatch")
    }
    let sans = leaf
        .subject_alt_names()
        .context("certificate lacks DNS names")?
        .iter()
        .filter_map(|s| s.dnsname().map(str::to_ascii_lowercase))
        .collect();
    let certs = rustls_pemfile::certs(&mut certificate_pem.as_bytes())
        .collect::<std::io::Result<Vec<_>>>()?;
    let private = rustls_pemfile::private_key(&mut private_key_pem.as_bytes())?
        .context("missing private key")?;
    let quic = Arc::new(CertifiedKey::new(certs, any_supported_type(&private)?));
    quic.keys_match()?;
    Ok(Material {
        chain,
        key,
        quic,
        sans,
    })
}
// nested reports whether a equals b or one is a subdomain of the other.
fn nested(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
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
/// valid_page_root accepts what the backend stores: empty, or plain segments joined by `/`,
/// with no empty, `.` or `..` segment, no backslash or control character, and at most 200
/// bytes.
fn valid_page_root(root: &str) -> bool {
    root.is_empty()
        || (root.len() <= 200
            && root.split('/').all(|segment| {
                !segment.is_empty()
                    && segment != "."
                    && segment != ".."
                    && !segment.contains('\\')
                    && !segment.chars().any(char::is_control)
            }))
}

/// validate_label accepts one DNS label: no dots and no wildcard.
fn validate_label(label: &str) -> Result<()> {
    if label.contains('.') || label.starts_with('*') {
        bail!("invalid hostname label")
    }
    validate_host(label)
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
        Some(
            config
                .certificate(hello.server_name()?)?
                .material
                .quic
                .clone(),
        )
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
            serde_json::json!({"resumed":ssl.session_reused(),"version":match ssl.version_str(){"TLSv1.3"=>772,"TLSv1.2"=>771,_=>0},"cipher_suite":cipher,"proto":ssl.selected_alpn_protocol().map(|p|String::from_utf8_lossy(p).into_owned()).unwrap_or_default(),"server_name":ssl.servername(pingora::tls::ssl::NameType::HOST_NAME).unwrap_or(""),"key_exchange_group":crate::tls::negotiated_group(ssl).unwrap_or_default()}),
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
        let cert = &cert.material;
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
            endpoint: "10.0.0.10:7444".into(),
            instance_id: "instance".into(),
            edge_token: "a".repeat(64),
            logs_account_id: "7".into(),
            ..Default::default()
        });
        state.apply(snap.clone()).unwrap();
        let current = state.config.load_full().unwrap();
        let bucket = current.bucket("tenant", "path_style").unwrap();
        assert!(std::ptr::eq(
            bucket,
            current.copy_source("ns", "path_style").unwrap()
        ));
        assert!(std::ptr::eq(
            bucket,
            current.bucket_for_volume("volume").unwrap()
        ));
        assert!(current.bucket("other", "path_style").is_none());
        assert!(current.copy_source("other", "path_style").is_none());
        for endpoint in [
            "http://203.0.113.1:7444",
            "http://user@10.0.0.10:7444",
            "http://10.0.0.10:7444/path",
            "http://0.0.0.0:7444",
        ] {
            let mut bad = snap.clone();
            bad.storage_buckets[0].endpoint = endpoint.into();
            assert!(state.apply(bad).is_err());
        }
        let mut bad = snap.clone();
        bad.storage_buckets[0].logs_account_id = "07".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.storage_buckets.push(bad.storage_buckets[0].clone());
        bad.storage_buckets[1].name = "other".into();
        assert!(state.apply(bad).is_err(), "two buckets for one volume");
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
        assert_eq!(c.route("app.example.com", "/api").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/api/").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/api/x").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/API/x").unwrap().path, "/api");
        assert_eq!(c.route("app.example.com", "/apiculture").unwrap().path, "");
        assert!(c.route("unknown.example.com", "/").is_none());
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(host_matches("*.EXAMPLE.COM", "a.example.com"));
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
    const ED448: openssl::nid::Nid = openssl::nid::Nid::from_raw(openssl_sys::NID_ED448);
    /// A self-signed certificate for `names` on the given curve (or Ed448), as PEM chain
    /// and key.
    fn certificate(names: &[&str], curve: openssl::nid::Nid) -> (String, String) {
        use openssl::{
            asn1::Asn1Time, bn::BigNum, ec::EcGroup, ec::EcKey, hash::MessageDigest,
            x509::X509NameBuilder, x509::extension::SubjectAlternativeName,
        };
        let ed448 = curve == ED448;
        let key = if ed448 {
            PKey::generate_ed448().unwrap()
        } else {
            PKey::from_ec_key(EcKey::generate(&EcGroup::from_curve_name(curve).unwrap()).unwrap())
                .unwrap()
        };
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", names[0]).unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let mut san = SubjectAlternativeName::new();
        for n in names {
            san.dns(n);
        }
        let ext = san.build(&b.x509v3_context(None, None)).unwrap();
        b.append_extension(ext).unwrap();
        let digest = if ed448 {
            MessageDigest::null()
        } else {
            MessageDigest::sha256()
        };
        b.sign(&key, digest).unwrap();
        let pem = String::from_utf8(b.build().to_pem().unwrap()).unwrap();
        let key = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
        (pem, key)
    }
    fn entry(names: &[&str], pem: &str, key: &str) -> crate::proto::Certificate {
        crate::proto::Certificate {
            names: names.iter().map(|n| n.to_string()).collect(),
            certificate_pem: pem.into(),
            private_key_pem: key.into(),
            ..Default::default()
        }
    }
    // K1: an uppercase wildcard works, and a certificate kproxy can't load is skipped
    // without holding back the rest of the snapshot.
    #[test]
    fn bad_certificate_is_skipped_not_the_snapshot() {
        let state = state();
        let (wild, wild_key) = certificate(&["*.EXAMPLE.COM"], openssl::nid::Nid::X9_62_PRIME256V1);
        // rustls can't sign with Ed448, so HTTP/3 can't serve it.
        let (ed448, ed448_key) = certificate(&["bad.example.org"], ED448);
        // aws-lc-rs signs with P-521 (ring could not).
        let (p521, p521_key) = certificate(&["p521.example.org"], openssl::nid::Nid::SECP521R1);
        let mut snap = snapshot();
        snap.certificates = vec![
            entry(&["*.example.com"], &wild, &wild_key),
            entry(&["bad.example.org"], &ed448, &ed448_key),
            entry(&["p521.example.org"], &p521, &p521_key),
        ];
        let skipped = state.apply(snap).unwrap();
        assert_eq!(skipped, vec!["bad.example.org".to_string()]);
        let c = state.config.load_full().unwrap();
        assert!(c.route("app.example.com", "/").is_some());
        assert!(c.certificate("App.Example.com").is_some());
        assert!(c.certificate("a.b.example.com").is_none());
        assert!(c.certificate("bad.example.org").is_none());
        assert!(c.certificate("p521.example.org").is_some());
    }
    // Protocol 2: a certificate named by hash is used once fetched, and dropped from the
    // cache when no snapshot names it.
    #[test]
    fn certificates_by_hash_are_fetched_once() {
        let state = state();
        let (pem, key) = certificate(&["app.example.com"], openssl::nid::Nid::X9_62_PRIME256V1);
        let hash = "c".repeat(64);
        let mut snap = snapshot();
        snap.protocol_version = 2;
        snap.certificates = vec![crate::proto::Certificate {
            names: vec!["app.example.com".into()],
            sha256: hash.clone(),
            ..Default::default()
        }];
        assert_eq!(state.missing_certificates(&snap), vec![hash.clone()]);
        assert_eq!(
            state.apply(snap.clone()).unwrap(),
            vec!["app.example.com".to_string()]
        );
        state.store_certificates(vec![crate::proto::Certificate {
            sha256: hash.clone(),
            ..entry(&["app.example.com"], &pem, &key)
        }]);
        assert!(state.missing_certificates(&snap).is_empty());
        assert!(state.apply(snap).unwrap().is_empty());
        assert!(
            state
                .config
                .load_full()
                .unwrap()
                .certificate("app.example.com")
                .is_some()
        );
        state.apply(snapshot()).unwrap();
        assert!(state.materials.lock().unwrap().is_empty());
    }
    // The indexes keep the old first-match order across exact and wildcard hosts.
    #[test]
    fn route_index_keeps_snapshot_order() {
        let state = state();
        let mut snap = snapshot();
        snap.routes = vec![
            Route {
                hosts: vec!["*.example.com".into()],
                path: "/w".into(),
                ..Default::default()
            },
            Route {
                hosts: vec!["App.Example.com".into()],
                ..Default::default()
            },
            Route {
                hosts: vec!["*.example.com".into()],
                ..Default::default()
            },
        ];
        state.apply(snap).unwrap();
        let c = state.config.load_full().unwrap();
        assert_eq!(c.route("app.example.com", "/w/x").unwrap().path, "/w");
        assert_eq!(
            c.route("APP.example.com", "/").unwrap().hosts[0],
            "App.Example.com"
        );
        assert_eq!(
            c.route("other.example.com", "/").unwrap().hosts[0],
            "*.example.com"
        );
        assert!(c.route("a.b.example.com", "/").is_none());
        assert!(c.route("example.com", "/").is_none());
    }
    #[test]
    fn page_sites_validate_and_index() {
        let state = state();
        let mut snap = snapshot();
        snap.storage_domain = "s3.example.com".into();
        snap.pages_domain = "pages.example.com".into();
        snap.storage_buckets.push(crate::proto::StorageBucket {
            namespace_id: "ns".into(),
            namespace_slug: "tenant".into(),
            volume_id: "volume".into(),
            name: "data".into(),
            runner_id: "runner".into(),
            endpoint: "10.0.0.10:7444".into(),
            instance_id: "instance".into(),
            edge_token: "a".repeat(64),
            logs_account_id: "7".into(),
            ..Default::default()
        });
        snap.page_sites.push(crate::proto::PageSite {
            page_id: "page".into(),
            page_name: "blog".into(),
            namespace_id: "ns".into(),
            namespace_slug: "tenant".into(),
            volume_id: "volume".into(),
            volume_name: "data".into(),
            spa: true,
            available: true,
            logs_account_id: "7".into(),
            domains: vec![crate::proto::PageDomain {
                hostname: "shop.example.com".into(),
                domain_id: "domain".into(),
            }],
            redirect_host: "shop.example.com".into(),
            root: "static".into(),
        });
        state.apply(snap.clone()).unwrap();
        let config = state.config.load_full().unwrap();
        assert_eq!(
            config
                .page("BLOG.TENANT.PAGES.EXAMPLE.COM")
                .unwrap()
                .page_id,
            "page"
        );
        assert!(config.page("other.tenant.pages.example.com").is_none());
        assert_eq!(config.page("SHOP.EXAMPLE.COM").unwrap().page_id, "page");
        assert_eq!(config.page_domain("shop.example.com"), Some("domain"));
        assert!(
            config
                .page_domain("blog.tenant.pages.example.com")
                .is_none()
        );
        assert_eq!(
            config.page_default_host(config.page("shop.example.com").unwrap()),
            "blog.tenant.pages.example.com"
        );
        assert_eq!(config.bucket_for_volume("volume").unwrap().name, "data");

        // Each bad entry keeps the previous snapshot.
        let mut bad = snap.clone();
        bad.pages_domain = "".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].page_name = "bad_name".into();
        assert!(state.apply(bad).is_err());
        for label in ["a.b", "*.blog"] {
            let mut bad = snap.clone();
            bad.page_sites[0].page_name = label.into();
            assert!(state.apply(bad).is_err(), "{label}");
            let mut bad = snap.clone();
            bad.page_sites[0].namespace_slug = label.into();
            assert!(state.apply(bad).is_err(), "{label}");
        }
        let mut bad = snap.clone();
        bad.page_sites[0].logs_account_id = "07".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.pages_domain = "pages.s3.example.com".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.routes.push(crate::proto::Route {
            hosts: vec!["blog.tenant.pages.example.com".into()],
            ..Default::default()
        });
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites.push(bad.page_sites[0].clone());
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].domains[0].domain_id = "".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].domains[0].hostname = "*.example.com".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].domains[0].hostname = "app.example.com".into();
        bad.routes.push(crate::proto::Route {
            hosts: vec!["app.example.com".into()],
            ..Default::default()
        });
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].domains[0].hostname = "bucket.s3.example.com".into();
        assert!(state.apply(bad).is_err());
        let mut bad = snap.clone();
        bad.page_sites[0].redirect_host = "other.example.com".into();
        assert!(state.apply(bad).is_err());
        for root in ["/static", "static/", "a//b", "../x", "a/./b", "a\\b"] {
            let mut bad = snap.clone();
            bad.page_sites[0].root = root.into();
            assert!(state.apply(bad).is_err(), "{root}");
        }
        let mut bad = snap.clone();
        bad.page_sites[0].domains.push(crate::proto::PageDomain {
            hostname: "shop.example.com".into(),
            domain_id: "other".into(),
        });
        assert!(state.apply(bad).is_err());
        assert_eq!(
            state
                .config
                .load_full()
                .unwrap()
                .page("blog.tenant.pages.example.com")
                .unwrap()
                .page_id,
            "page"
        );
    }
    #[test]
    fn pages_are_real_html() {
        for page in [
            crate::proxy::not_found(),
            crate::proxy::unavailable(),
            crate::proxy::page_not_found(),
            crate::proxy::page_missing(),
            crate::proxy::page_unavailable(),
        ] {
            assert!(page.starts_with("<!doctype html>\n"));
            assert!(page.contains("<html lang=\"en\">"));
            assert!(!page.contains("\\n<html"));
        }
    }
}
