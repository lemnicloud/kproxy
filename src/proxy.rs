use crate::{
    balance::{Pool, Upstream},
    proto::Route,
    state::{Config, State},
};
use async_trait::async_trait;
use bytes::Bytes;
use pingora::{
    http::{RequestHeader, ResponseHeader},
    modules::http::{
        HttpModules,
        compression::{ResponseCompression, ResponseCompressionBuilder},
    },
    prelude::*,
    protocols::http::compression::Algorithm,
    proxy::FailToProxy,
};
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

pub struct Proxy {
    pub state: Arc<State>,
    pub bridge_only: bool,
}
pub struct Context {
    metrics: Arc<crate::metrics::Metrics>,
    started: Instant,
    config: Option<Arc<Config>>,
    route: Option<Route>,
    client_ip: IpAddr,
    remote: SocketAddr,
    tls: bool,
    request: Value,
    selected: Option<Arc<Upstream>>,
    connected: bool,
    tried: HashSet<SocketAddr>,
    pool: Option<Arc<Pool>>,
    proto: String,
    storage: Option<crate::proto::StorageBucket>,
    s3: bool,
    page: Option<crate::proto::PageSite>,
    security: &'static str,
    body_buffered: bool,
    anubis_proxy: bool,
    activity: Option<crate::ondemand::Request>,
    retry_after: Option<u64>,
}
impl Drop for Context {
    fn drop(&mut self) {
        self.metrics.active.fetch_sub(1, Ordering::Relaxed);
        if self.connected {
            self.metrics
                .upstream_connections
                .fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(u) = self.selected.take() {
            u.release();
        }
    }
}

// HTTP/2 and HTTP/3 can split Cookie for compression. HTTP/1 upstreams need one
// field joined with "; " (RFC 9113 §8.2.3 / RFC 9114 §4.2.1), not comma folding.
pub(crate) fn coalesce_cookies(
    headers: &mut http::HeaderMap,
) -> std::result::Result<(), http::header::InvalidHeaderValue> {
    if let Some(value) = combined_cookie(headers)? {
        headers.insert(http::header::COOKIE, value);
    }
    Ok(())
}

fn combined_cookie(
    headers: &http::HeaderMap,
) -> std::result::Result<Option<http::HeaderValue>, http::header::InvalidHeaderValue> {
    let values = headers.get_all(http::header::COOKIE);
    if values.iter().count() < 2 {
        return Ok(None);
    }
    let mut combined = Vec::new();
    let mut sensitive = false;
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            combined.extend_from_slice(b"; ");
        }
        combined.extend_from_slice(value.as_bytes());
        sensitive |= value.is_sensitive();
    }
    let mut value = http::HeaderValue::from_bytes(&combined)?;
    value.set_sensitive(sensitive);
    Ok(Some(value))
}

// Access log limits, so one request can't write a line the collector refuses (K2).
const LOG_HEADER_VALUE_MAX: usize = 2048;
const LOG_HEADERS_MAX: usize = 64;
const LOG_URI_MAX: usize = 8192;
const LOG_RECORD_MAX: usize = 256 * 1024;

/// Cuts a logged value at `max` bytes, on a character boundary, and marks the cut.
fn clip(value: String, max: usize) -> String {
    if value.len() <= max {
        return value;
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…[truncated]", &value[..end])
}

fn headers(headers: &http::HeaderMap) -> Value {
    let mut map = serde_json::Map::new();
    for name in headers.keys() {
        if name.as_str().starts_with("x-kproxy-") || name.as_str().starts_with("x-crowdsec-") {
            continue;
        };
        if map.len() == LOG_HEADERS_MAX {
            map.insert("_truncated".into(), json!(true));
            break;
        }
        let sensitive = matches!(
            name.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-amz-security-token"
        );
        let vals: Vec<_> = headers
            .get_all(name)
            .iter()
            .take(LOG_HEADERS_MAX)
            .map(|v| {
                if sensitive {
                    "REDACTED".into()
                } else {
                    let value = if name.as_str() == "referer" {
                        crate::s3::redact_uri(&String::from_utf8_lossy(v.as_bytes()))
                    } else {
                        String::from_utf8_lossy(v.as_bytes()).into_owned()
                    };
                    clip(value, LOG_HEADER_VALUE_MAX)
                }
            })
            .collect();
        map.insert(name.to_string(), json!(vals));
    }
    Value::Object(map)
}

/// Serializes an access log record, dropping its headers if it is still too long.
fn log_line(mut record: Value) -> String {
    let line = record.to_string();
    if line.len() <= LOG_RECORD_MAX {
        return line;
    }
    if let Some(request) = record.get_mut("request").and_then(Value::as_object_mut) {
        request.remove("headers");
    }
    if let Some(record) = record.as_object_mut() {
        record.remove("resp_headers");
        record.insert("truncated".into(), json!(true));
    }
    record.to_string()
}
/// Headers that name the client's address or the proxies in between. From a peer outside
/// `trusted_proxy_cidrs` they are whatever the client sent, so they are removed (K9).
const CLIENT_ADDRESS_HEADERS: &[&str] = &[
    "forwarded",
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-ipcountry",
    "cf-visitor",
    "cf-ray",
    "x-client-ip",
    "x-cluster-client-ip",
    "fastly-client-ip",
    "x-original-forwarded-for",
    "x-forwarded-prefix",
    "x-forwarded-port",
    "x-forwarded-server",
];
/// The ones Cloudflare sets, kept when the request came through a trusted peer, so apps
/// behind Cloudflare keep working.
const CLOUDFLARE_HEADERS: &[&str] = &[
    "true-client-ip",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "cf-ipcountry",
    "cf-visitor",
    "cf-ray",
];

/// Removes client-supplied address headers, keeps Cloudflare's from a trusted peer with
/// `CF-Connecting-IP` set to the address kproxy worked out, and sets `Forwarded` to match
/// the `X-Forwarded-*` headers. A route's `client_ip_header` (from its service's runtime, e.g.
/// `CF-Connecting-IP` for apps written for Cloudflare) is set to the client from any peer; a name
/// that isn't a valid header is ignored.
pub(crate) fn client_address_headers(
    req: &mut RequestHeader,
    trusted_peer: bool,
    client_ip_header: &str,
    client: std::net::IpAddr,
    proto: &str,
    host: Option<&str>,
) -> Result<()> {
    for name in CLIENT_ADDRESS_HEADERS {
        if !(trusted_peer && CLOUDFLARE_HEADERS.contains(name)) {
            req.remove_header(*name);
        }
    }
    if trusted_peer && req.headers.contains_key("cf-connecting-ip") {
        req.insert_header("CF-Connecting-IP", client.to_string())?;
    }
    if let Ok(name) = http::HeaderName::from_bytes(client_ip_header.as_bytes()) {
        req.insert_header(name, client.to_string())?;
    }
    let node = match client {
        std::net::IpAddr::V4(ip) => ip.to_string(),
        std::net::IpAddr::V6(ip) => format!("\"[{ip}]\""),
    };
    let mut forwarded = format!("for={node};proto={proto}");
    if let Some(host) = host.filter(|h| !h.contains(['"', '\\']) && h.is_ascii()) {
        forwarded.push_str(&format!(";host=\"{host}\""));
    }
    req.insert_header("Forwarded", forwarded)?;
    Ok(())
}

/// Where a request for exactly a stripped prefix route's path (`/api` for `/api`) is sent:
/// `/api/`, keeping the query string and the client's case. Stripped, the target would get
/// `/` while the browser stays on `/api`, so its relative links would resolve against the
/// site root and miss the route. Without strip_path the target sees `/api` itself and
/// serves it as it likes, so the bare prefix is proxied.
fn slash_redirect(route: &Route, path: &str, query: Option<&str>) -> Option<String> {
    (route.strip_path
        && !route.exact
        && !route.path.is_empty()
        && path.eq_ignore_ascii_case(&route.path))
    .then(|| {
        let query = query.map(|q| format!("?{q}")).unwrap_or_default();
        format!("{path}/{query}")
    })
}
fn is_tls(s: &Session) -> bool {
    s.digest().and_then(|d| d.ssl_digest.as_ref()).is_some()
}
pub(crate) fn defaults(state: &State, response: &mut ResponseHeader, tls: bool) -> Result<()> {
    for (k, v) in [
        ("Server", "angelcloud"),
        ("X-Powered-By", "internet"),
        ("X-Content-Type-Options", "nosniff"),
    ] {
        response.insert_header(k, v)?;
    }
    response.remove_header("Via");
    if tls {
        response.insert_header("Strict-Transport-Security", "max-age=15768000; preload")?;
        if state.quic_ready.load(Ordering::Acquire) {
            response.insert_header("Alt-Svc", format!("h3=\":{}\"; ma=86400", state.quic_port))?;
        }
    }
    Ok(())
}
async fn reply(
    state: &State,
    s: &mut Session,
    ctx: &Context,
    status: u16,
    body: &str,
    content_type: &str,
    location: Option<String>,
) -> Result<bool> {
    let mut response = ResponseHeader::build(status, Some(8))?;
    defaults(state, &mut response, ctx.tls)?;
    response.insert_header("Content-Type", content_type)?;
    response.insert_header("Content-Length", body.len().to_string())?;
    if status == 403
        || status == 303
        || s.req_header()
            .uri
            .path()
            .starts_with("/.well-known/acme-challenge/")
    {
        response.insert_header("Cache-Control", "no-store")?;
    }
    if let Some(seconds) = ctx.retry_after {
        response.insert_header("Retry-After", seconds.to_string())?;
    }
    if status == 405 {
        response.insert_header("Allow", "GET")?;
    }
    if let Some(location) = location {
        response.insert_header("Location", location)?;
    }
    let head = s.req_header().method == http::Method::HEAD;
    s.write_response_header(Box::new(response), head || body.is_empty())
        .await?;
    if !head && !body.is_empty() {
        s.write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
            .await?;
    }
    Ok(true)
}
pub fn not_found() -> &'static str {
    include_str!("../html/4xx.html")
}
pub fn unavailable() -> &'static str {
    include_str!("../html/5xx.html")
}
/// The page error documents: a site has no file at a path, no site answers on a pages-domain
/// host, or a site can't serve right now. They say "site", not "service".
pub fn page_not_found() -> &'static str {
    include_str!("../html/page-404.html")
}
pub fn page_missing() -> &'static str {
    include_str!("../html/page-missing.html")
}
pub fn page_unavailable() -> &'static str {
    include_str!("../html/page-5xx.html")
}
pub fn forbidden() -> &'static str {
    include_str!("../html/403.html")
}

#[async_trait]
impl ProxyHttp for Proxy {
    type CTX = Context;
    fn new_ctx(&self) -> Context {
        self.state.metrics.active.fetch_add(1, Ordering::Relaxed);
        Context {
            metrics: self.state.metrics.clone(),
            started: Instant::now(),
            config: None,
            route: None,
            client_ip: "0.0.0.0".parse().unwrap(),
            remote: "0.0.0.0:0".parse().unwrap(),
            tls: false,
            request: Value::Null,
            selected: None,
            connected: false,
            tried: HashSet::new(),
            pool: None,
            proto: String::new(),
            storage: None,
            s3: false,
            page: None,
            security: "off",
            body_buffered: false,
            anubis_proxy: false,
            activity: None,
            retry_after: None,
        }
    }
    fn init_downstream_modules(&self, modules: &mut HttpModules) {
        modules.add_module(ResponseCompressionBuilder::enable(4));
    }
    async fn request_filter(&self, s: &mut Session, ctx: &mut Context) -> Result<bool> {
        self.state.requests.fetch_add(1, Ordering::Relaxed);
        ctx.remote = s
            .client_addr()
            .and_then(|a| a.as_inet())
            .copied()
            .unwrap_or(ctx.remote);
        ctx.tls = is_tls(s);
        ctx.proto = format!("{:?}", s.req_header().version);
        if self.bridge_only {
            let valid = s
                .req_header()
                .headers
                .get("x-kproxy-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s == self.state.bridge_token);
            if !valid {
                return reply(&self.state, s, ctx, 403, "Forbidden\n", "text/plain", None).await;
            }
            if let Some(remote) = s
                .req_header()
                .headers
                .get("x-kproxy-peer")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
            {
                ctx.remote = remote;
            }
            ctx.tls = true;
            ctx.proto = "HTTP/3.0".into();
        }
        ctx.remote = SocketAddr::new(ctx.remote.ip().to_canonical(), ctx.remote.port());
        ctx.config = self.state.config.load_full();
        let authority = s
            .req_header()
            .headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_else(|| {
                s.req_header()
                    .uri
                    .authority()
                    .map(|v| v.as_str())
                    .unwrap_or("")
            })
            .to_string();
        let host = authority
            .parse::<http::uri::Authority>()
            .ok()
            .map(|a| a.host().trim_end_matches('.').to_ascii_lowercase())
            .unwrap_or_default();
        ctx.client_ip = ctx
            .config
            .as_ref()
            .map(|c| c.client_ip(ctx.remote.ip(), &s.req_header().headers))
            .unwrap_or(ctx.remote.ip());
        let target = s
            .req_header()
            .uri
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/");
        ctx.request = json!({"remote_ip":ctx.remote.ip().to_string(),"remote_port":ctx.remote.port().to_string(),"client_ip":ctx.client_ip.to_string(),"proto":ctx.proto,"method":s.req_header().method.as_str(),"host":authority,"uri":clip(crate::s3::redact_uri(target),LOG_URI_MAX),"headers":headers(&s.req_header().headers)});
        if ctx.tls {
            let metadata = if self.bridge_only {
                s.req_header()
                    .headers
                    .get("x-kproxy-tls")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| serde_json::from_str::<Value>(v).ok())
            } else {
                s.digest()
                    .and_then(|d| d.ssl_digest.as_ref())
                    .and_then(|d| d.extension.get::<crate::state::TlsMetadata>())
                    .map(|m| m.0.clone())
            };
            if let Some(metadata) = metadata {
                ctx.request["tls"] = metadata;
            }
        }
        // Internal transport metadata is never forwarded to applications.
        for name in ["x-kproxy-token", "x-kproxy-peer", "x-kproxy-tls"] {
            s.req_header_mut().remove_header(name);
        }
        if let Some(config) = ctx.config.clone()
            && crate::s3::is_host(&config, &host)
            && (ctx.tls
                || !s
                    .req_header()
                    .uri
                    .path()
                    .starts_with("/.well-known/acme-challenge/"))
        {
            ctx.s3 = true;

            if let Some(compression) = s.downstream_modules_ctx.get_mut::<ResponseCompression>() {
                compression.adjust_level(0);
            }

            let (handled, bucket) =
                crate::s3::serve(&self.state, &config, s, &host, ctx.tls, &mut ctx.storage).await?;
            ctx.storage = bucket;
            return Ok(handled);
        }
        if let Some(config) = ctx.config.clone()
            && let Some(site) = config.page(&host)
            && (ctx.tls
                || !s
                    .req_header()
                    .uri
                    .path()
                    .starts_with("/.well-known/acme-challenge/"))
        {
            ctx.page = Some(site.clone());
            if !ctx.tls {
                // Pages redirect plain HTTP to HTTPS, or straight to the page's redirect
                // domain in one hop, except ACME HTTP-01 challenges.
                let target = s
                    .req_header()
                    .uri
                    .path_and_query()
                    .map(|v| v.as_str())
                    .unwrap_or("/");
                let redirect = if !site.redirect_host.is_empty()
                    && host.eq_ignore_ascii_case(&config.page_default_host(site))
                {
                    &site.redirect_host
                } else {
                    &host
                };
                let location = format!("https://{redirect}{target}");
                return reply(&self.state, s, ctx, 308, "", "text/plain", Some(location)).await;
            }
            let encoding = crate::compression::choose(&s.req_header().headers);
            let mut normalized = s.req_header().clone();
            normalized.remove_header("Accept-Encoding");
            if let Ok(Some(name)) = encoding {
                normalized.insert_header("Accept-Encoding", name)?;
            }
            if let Some(compression) = s.downstream_modules_ctx.get_mut::<ResponseCompression>() {
                **compression = pingora::protocols::http::compression::ResponseCompressionCtx::new(
                    4, false, false,
                );
                compression.request_filter(&normalized);
            }
            if encoding.is_err() {
                return reply(
                    &self.state,
                    s,
                    ctx,
                    406,
                    "No acceptable content encoding\n",
                    "text/plain",
                    None,
                )
                .await;
            }
            return crate::pages::serve(&self.state, &config, s, site, &host, ctx.tls).await;
        }
        let encoding = crate::compression::choose(&s.req_header().headers);
        let mut normalized = s.req_header().clone();
        normalized.remove_header("Accept-Encoding");
        if let Ok(Some(name)) = encoding {
            normalized.insert_header("Accept-Encoding", name)?;
        }
        if let Some(compression) = s.downstream_modules_ctx.get_mut::<ResponseCompression>() {
            **compression =
                pingora::protocols::http::compression::ResponseCompressionCtx::new(4, false, false);
            compression.request_filter(&normalized);
        }
        if encoding.is_err() {
            return reply(
                &self.state,
                s,
                ctx,
                406,
                "No acceptable content encoding\n",
                "text/plain",
                None,
            )
            .await;
        }
        let path = s.req_header().uri.path().to_string();
        if let Some((route, pool)) = ctx
            .config
            .as_ref()
            .and_then(|c| c.route_with_pool(&host, &path))
        {
            ctx.route = Some(route.clone());
            ctx.pool = Some(pool.clone());
        }
        if let Some(token) = path.strip_prefix("/.well-known/acme-challenge/") {
            if s.req_header().method != http::Method::GET {
                return reply(
                    &self.state,
                    s,
                    ctx,
                    405,
                    "Method not allowed\n",
                    "text/plain; charset=utf-8",
                    None,
                )
                .await;
            }
            if token.is_empty()
                || token.len() > 512
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return reply(
                    &self.state,
                    s,
                    ctx,
                    404,
                    not_found(),
                    "text/html; charset=utf-8",
                    None,
                )
                .await;
            }
            return match crate::control::challenge(&self.state, &host, token).await {
                Ok(body) => {
                    reply(
                        &self.state,
                        s,
                        ctx,
                        200,
                        &body,
                        "text/plain; charset=utf-8",
                        None,
                    )
                    .await
                }
                Err(error)
                    if matches!(
                        error.code(),
                        tonic::Code::NotFound | tonic::Code::InvalidArgument
                    ) =>
                {
                    reply(
                        &self.state,
                        s,
                        ctx,
                        404,
                        not_found(),
                        "text/html; charset=utf-8",
                        None,
                    )
                    .await
                }
                Err(_) => {
                    reply(
                        &self.state,
                        s,
                        ctx,
                        503,
                        unavailable(),
                        "text/html; charset=utf-8",
                        None,
                    )
                    .await
                }
            };
        }
        let Some(_config) = &ctx.config else {
            return reply(
                &self.state,
                s,
                ctx,
                503,
                unavailable(),
                "text/html; charset=utf-8",
                None,
            )
            .await;
        };
        let Some(route) = ctx.route.clone() else {
            // A host under the pages domain with no page is a missing site, not a service.
            let on_pages = ctx.config.as_ref().is_some_and(|config| {
                let domain = &config.snapshot.pages_domain;
                !domain.is_empty() && host.to_ascii_lowercase().ends_with(&format!(".{domain}"))
            });
            return reply(
                &self.state,
                s,
                ctx,
                404,
                if on_pages {
                    page_missing()
                } else {
                    not_found()
                },
                "text/html; charset=utf-8",
                None,
            )
            .await;
        };
        if route.response_status != 0 {
            return reply(
                &self.state,
                s,
                ctx,
                route.response_status as u16,
                &route.response_body,
                "text/plain; charset=utf-8",
                None,
            )
            .await;
        }
        if path == "/.well-known/secret.txt" {
            return reply(
                &self.state,
                s,
                ctx,
                200,
                include_str!("../html/secret.txt"),
                "text/plain; charset=utf-8",
                None,
            )
            .await;
        }
        if route.anubis_enabled {
            let anubis = self
                .state
                .anubis
                .as_ref()
                .ok_or_else(|| Error::new(ErrorType::HTTPStatus(502)))?;
            if path.starts_with("/.within.website/") {
                // Route challenge assets/API through the normal streaming proxy.
                // Never strip a customer path prefix or redirect to another host.
                let mut challenge = route.clone();
                challenge.upstreams = vec![anubis.address.to_string()];
                challenge.path.clear();
                challenge.strip_path = false;
                challenge.redirect_host.clear();
                challenge.https_only = false;
                ctx.route = Some(challenge);
                ctx.pool = Some(anubis.pool.clone());
                ctx.anubis_proxy = true;
                ctx.security = "anubis_challenge";
                return Ok(false);
            }
            let authority = ctx.request["host"].as_str().unwrap_or(&host);
            let status = anubis
                .check(s.req_header(), authority, ctx.client_ip, ctx.tls)
                .await
                .map_err(|e| {
                    Error::explain(
                        ErrorType::HTTPStatus(if e.is_timeout() { 504 } else { 502 }),
                        "Anubis authentication unavailable",
                    )
                })?;
            match status {
                200..=299 => {
                    ctx.security = "anubis_allow";
                }
                401 => {
                    ctx.security = "anubis_challenge";
                    return reply(
                        &self.state,
                        s,
                        ctx,
                        303,
                        "",
                        "text/plain",
                        Some(crate::anubis::challenge_location(&s.req_header().uri)),
                    )
                    .await;
                }
                403 => {
                    ctx.security = "anubis_deny";
                    return reply(
                        &self.state,
                        s,
                        ctx,
                        403,
                        forbidden(),
                        "text/html; charset=utf-8",
                        None,
                    )
                    .await;
                }
                _ => {
                    return Error::e_explain(
                        ErrorType::HTTPStatus(502),
                        "Unexpected Anubis authentication response",
                    );
                }
            }
        }
        if let Some(policy) = &route.traffic
            && let Some(status) = self.protect_service(s, ctx, policy).await?
        {
            return reply(
                &self.state,
                s,
                ctx,
                status,
                if status == 403 {
                    forbidden()
                } else if status == 413 {
                    "Request body exceeds inspection limit\n"
                } else {
                    "Security inspection unavailable\n"
                },
                if status == 403 {
                    "text/html; charset=utf-8"
                } else {
                    "text/plain; charset=utf-8"
                },
                None,
            )
            .await;
        }
        if !route.redirect_host.is_empty() || route.https_only && !ctx.tls {
            let location = format!(
                "https://{}{}",
                if route.redirect_host.is_empty() {
                    &host
                } else {
                    &route.redirect_host
                },
                s.req_header()
                    .uri
                    .path_and_query()
                    .map(|v| v.as_str())
                    .unwrap_or("/")
            );
            return reply(&self.state, s, ctx, 308, "", "text/plain", Some(location)).await;
        }
        if let Some(location) = slash_redirect(&route, &path, s.req_header().uri.query()) {
            return reply(&self.state, s, ctx, 308, "", "text/plain", Some(location)).await;
        }

        if let Some(id) = route.identity.as_ref() {
            ctx.activity = self.state.services.begin(&id.service_id);
            if route.wakeable {
                ctx.pool = None;
                if let Some(activity) = &ctx.activity {
                    match crate::ondemand::upstreams(
                        &self.state,
                        activity,
                        ctx.route.as_ref().unwrap(),
                        &host,
                        &path,
                    )
                    .await
                    {
                        Ok(ready) => ctx.pool = Some(ready),
                        Err(retry) => ctx.retry_after = Some(retry.max(1)),
                    }
                }
            }
        }
        if ctx.pool.as_ref().is_none_or(|pool| pool.len() == 0) {
            return reply(
                &self.state,
                s,
                ctx,
                503,
                unavailable(),
                "text/html; charset=utf-8",
                None,
            )
            .await;
        }

        if let Some(compression) = s.downstream_modules_ctx.get_mut::<ResponseCompression>() {
            compression.adjust_algorithm_level(Algorithm::Gzip, 4);
            compression.adjust_algorithm_level(Algorithm::Brotli, 4);
            compression.adjust_algorithm_level(Algorithm::Zstd, 3);
        }
        Ok(false)
    }
    async fn upstream_peer(&self, _s: &mut Session, ctx: &mut Context) -> Result<Box<HttpPeer>> {
        if let Some(previous) = ctx.selected.take() {
            previous.release();
        }
        let Some(upstream) = ctx.pool.as_ref().and_then(|p| p.select(&ctx.tried)) else {
            return Error::e_explain(ErrorType::HTTPStatus(503), "no available upstream");
        };
        if !ctx.tried.is_empty() {
            ctx.metrics.retries.fetch_add(1, Ordering::Relaxed);
        }
        let address = upstream.address;
        ctx.selected = Some(upstream);
        ctx.tried.insert(address);
        let mut peer = HttpPeer::new(address, false, String::new());
        peer.options.connection_timeout = Some(Duration::from_secs(2));
        peer.options.read_timeout = Some(Duration::from_secs(60));
        peer.options.write_timeout = Some(Duration::from_secs(60));
        peer.options.idle_timeout = Some(Duration::from_secs(90));
        Ok(Box::new(peer))
    }
    // The upstream hop uses HTTP/1. Count busy connections, including reused
    // ones, from successful checkout through completion or cancellation.
    async fn connected_to_upstream(
        &self,
        _s: &mut Session,
        _reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _sock: std::os::windows::io::RawSocket,
        _digest: Option<&pingora::protocols::Digest>,
        ctx: &mut Context,
    ) -> Result<()> {
        if !ctx.connected {
            ctx.connected = true;
            ctx.metrics
                .upstream_connections
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }
    async fn upstream_request_filter(
        &self,
        _s: &mut Session,
        req: &mut RequestHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        if let Some(cookie) =
            combined_cookie(&req.headers).map_err(|_| Error::new(ErrorType::HTTPStatus(400)))?
        {
            req.insert_header("Cookie", cookie)?;
        }
        if ctx.anubis_proxy {
            req.remove_header("X-Original-URI");
            if let Some(host) = ctx.request["host"].as_str() {
                req.insert_header("Host", host)?;
            }
        }
        let trusted_peer = ctx
            .config
            .as_ref()
            .is_some_and(|c| c.trusted.iter().any(|n| n.contains(&ctx.remote.ip())));
        client_address_headers(
            req,
            trusted_peer,
            ctx.route
                .as_ref()
                .map_or("", |r| r.client_ip_header.as_str()),
            ctx.client_ip,
            if ctx.tls { "https" } else { "http" },
            ctx.request["host"].as_str(),
        )?;
        req.insert_header("X-Real-IP", ctx.client_ip.to_string())?;
        req.insert_header("X-Forwarded-For", ctx.client_ip.to_string())?;
        req.insert_header("X-Forwarded-Proto", if ctx.tls { "https" } else { "http" })?;
        if let Some(host) = ctx.request["host"].as_str() {
            req.insert_header("X-Forwarded-Host", host)?;
        }
        if ctx.body_buffered {
            req.remove_header("Expect");
        }
        let security_headers = req
            .headers
            .keys()
            .filter(|n| n.as_str().starts_with("x-crowdsec-"))
            .cloned()
            .collect::<Vec<_>>();
        for name in security_headers {
            req.remove_header(&name);
        }
        req.remove_header("X-Angel-Service-Id");
        req.remove_header("X-Angel-Service-Name");
        if let Some(route) = &ctx.route {
            if let Some(i) = &route.identity {
                req.insert_header("X-Angel-Service-Id", i.service_id.clone())?;
                req.insert_header("X-Angel-Service-Name", i.service_name.clone())?;
            }
            if route.strip_path {
                let path = if route.exact {
                    "/"
                } else {
                    req.uri
                        .path()
                        .get(route.path.len()..)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("/")
                };
                let query = req.uri.query().map(|q| format!("?{q}")).unwrap_or_default();
                let uri = format!("{path}{query}")
                    .parse()
                    .map_err(|_| Error::new(ErrorType::HTTPStatus(400)))?;
                req.set_uri(uri);
            }
        };
        Ok(())
    }
    async fn response_filter(
        &self,
        s: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Context,
    ) -> Result<()> {
        defaults(&self.state, response, ctx.tls)?;
        if let Some(u) = &ctx.selected {
            u.succeeded();
        }
        let no_transform = response
            .headers
            .get_all("cache-control")
            .iter()
            .chain(s.req_header().headers.get_all("cache-control").iter())
            .any(|v| {
                v.to_str()
                    .unwrap_or("")
                    .split(',')
                    .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
            });
        let event_stream = response
            .headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|t| t.starts_with("text/event-stream"));
        if (no_transform
            || event_stream
            || response.status.as_u16() == 206
            || response.headers.contains_key("content-encoding")
            || !response.headers.contains_key("content-length"))
            && let Some(c) = s.downstream_modules_ctx.get_mut::<ResponseCompression>()
        {
            c.adjust_level(0);
        };
        Ok(())
    }
    fn fail_to_connect(
        &self,
        _s: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Context,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if let Some(u) = &ctx.selected {
            ctx.metrics.failures.fetch_add(1, Ordering::Relaxed);
            u.failed();
        }
        e.set_retry(
            ctx.started.elapsed() < Duration::from_secs(5)
                && ctx.pool.as_ref().is_some_and(|r| ctx.tried.len() < r.len()),
        );
        e
    }
    // Once a request has reached an upstream, never replay it automatically.
    fn error_while_proxy(
        &self,
        _: &HttpPeer,
        _: &mut Session,
        mut e: Box<Error>,
        _: &mut Context,
        _: bool,
    ) -> Box<Error> {
        e.set_retry(false);
        e
    }
    async fn fail_to_proxy(&self, s: &mut Session, e: &Error, ctx: &mut Context) -> FailToProxy {
        let code = match e.etype() {
            ErrorType::HTTPStatus(c) => *c,
            ErrorType::ReadTimedout | ErrorType::WriteTimedout => 504,
            _ => 502,
        };
        if ctx.s3 && s.response_written().is_none() {
            let s3_code = match code {
                400 => "InvalidRequest",
                403 => "AccessDenied",
                404 => "NoSuchKey",
                409 => "Conflict",
                416 => "InvalidRange",
                507 => "InsufficientStorage",
                _ => "ServiceUnavailable",
            };
            let _ = crate::s3::error(&self.state, s, ctx.tls, code, s3_code).await;
        } else if s.response_written().is_none() {
            let _ = reply(
                &self.state,
                s,
                ctx,
                code,
                unavailable(),
                "text/html; charset=utf-8",
                None,
            )
            .await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }
    async fn logging(&self, s: &mut Session, _e: Option<&Error>, ctx: &mut Context) {
        let response = s.response_written();
        let status = response.map_or(0, |r| r.status.as_u16());
        let elapsed = ctx.started.elapsed();
        ctx.metrics.observe(status, elapsed);
        if ctx.s3 {
            ctx.metrics
                .s3_in
                .fetch_add(s.body_bytes_read() as u64, Ordering::Relaxed);
            ctx.metrics
                .s3_out
                .fetch_add(s.body_bytes_sent() as u64, Ordering::Relaxed);
        }
        let Some(log) = &self.state.access_log else {
            return;
        };
        let identity = ctx.route.as_ref().and_then(|r| r.identity.as_ref());
        let mut record = json!({"level":"info","ts":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),"logger":"http.log.access","msg":"handled request","request":ctx.request.take(),"bytes_read":s.body_bytes_read(),"user_id":"","duration":elapsed.as_secs_f64(),"size":s.body_bytes_sent(),"status":status,"resp_headers":response.map(|r|headers(&r.headers)).unwrap_or(json!({})),"logs_account_id":identity.map(|i|i.logs_account_id.as_str()).unwrap_or("0")});
        record["security"] = json!(ctx.security);
        if let Some(i) = identity {
            record["namespace_id"] = json!(i.namespace_id);
            record["service_id"] = json!(i.service_id);
            record["service_name"] = json!(i.service_name);
        }
        if let Some(bucket) = &ctx.storage {
            record["namespace_id"] = json!(bucket.namespace_id);
            if !bucket.volume_id.is_empty() {
                record["volume_id"] = json!(bucket.volume_id);
                record["volume_name"] = json!(bucket.name);
            }
            record["logs_account_id"] = json!(bucket.logs_account_id);
        }
        if let Some(page) = &ctx.page {
            record["namespace_id"] = json!(page.namespace_id);
            record["page_id"] = json!(page.page_id);
            record["page_name"] = json!(page.page_name);
            record["volume_id"] = json!(page.volume_id);
            record["volume_name"] = json!(page.volume_name);
            record["logs_account_id"] = json!(page.logs_account_id);
        }
        log.enqueue(log_line(record));
    }
}

impl Proxy {
    async fn protect_service(
        &self,
        s: &mut Session,
        ctx: &mut Context,
        p: &crate::proto::TrafficPolicy,
    ) -> Result<Option<u16>> {
        let engine = &self.state.crowdsec;
        let failure = |ctx: &mut Context| {
            ctx.security = "error";
            engine.failures.fetch_add(1, Ordering::Relaxed);
            if p.failure_action == "block" {
                Some(503)
            } else {
                None
            }
        };
        if p.crowdsec_ip {
            match engine.decision(ctx.client_ip) {
                Some(true) => {
                    ctx.security = "ip_ban";
                    engine.blocked.fetch_add(1, Ordering::Relaxed);
                    return Ok(Some(403));
                }
                Some(false) => ctx.security = "allow",
                None => {
                    if let Some(status) = failure(ctx) {
                        return Ok(Some(status));
                    }
                }
            }
        }
        if !p.appsec {
            return Ok(None);
        }
        let Ok(_permit) = engine.permits.try_acquire() else {
            return Ok(failure(ctx));
        };
        let body = if s.is_body_empty() {
            Bytes::new()
        } else {
            let length = s
                .req_header()
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<usize>().ok());
            if length.is_none_or(|n| n > p.body_limit_bytes as usize) {
                if p.oversize_action == "reject" {
                    ctx.security = "body_limit";
                    return Ok(Some(413));
                }
                ctx.security = "headers_only";
                Bytes::new()
            } else {
                if s.req_header()
                    .headers
                    .get("expect")
                    .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
                {
                    s.write_continue_response().await?;
                }
                s.enable_retry_buffering();
                let read = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut size = 0;
                    while let Some(chunk) = s.read_request_body().await? {
                        size += chunk.len();
                        if size > p.body_limit_bytes as usize || s.retry_buffer_truncated() {
                            return Err(Error::new(ErrorType::HTTPStatus(413)));
                        }
                    }
                    Ok::<_, Box<Error>>(s.get_retry_buffer().unwrap_or_default())
                })
                .await;
                match read {
                    Ok(Ok(body)) => {
                        ctx.body_buffered = true;
                        body
                    }
                    Ok(Err(error)) => {
                        ctx.security = "body_error";
                        return Ok(Some(if matches!(error.etype, ErrorType::HTTPStatus(413)) {
                            413
                        } else {
                            400
                        }));
                    }
                    Err(_) => {
                        ctx.security = "body_timeout";
                        return Ok(Some(408));
                    }
                }
            }
        };
        match engine
            .inspect(
                s.req_header(),
                ctx.client_ip,
                &ctx.proto,
                body,
                p.timeout_ms,
            )
            .await
        {
            Ok(true) => {
                if ctx.security != "headers_only" {
                    ctx.security = "allow"
                };
                Ok(None)
            }
            Ok(false) => {
                ctx.security = "appsec_ban";
                engine.blocked.fetch_add(1, Ordering::Relaxed);
                Ok(Some(403))
            }
            Err(_) => Ok(failure(ctx)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{
        HeaderMap, HeaderValue,
        header::{COOKIE, SET_COOKIE},
    };

    #[test]
    fn split_cookies_keep_all_values_in_order() {
        let mut headers = HeaderMap::new();
        headers.append(
            COOKIE,
            HeaderValue::from_static("session=first; theme=dark"),
        );
        headers.append(
            COOKIE,
            HeaderValue::from_static("wordpress_test_cookie=WP%20Cookie%20check"),
        );
        let mut last = HeaderValue::from_static("session=last");
        last.set_sensitive(true);
        headers.append(COOKIE, last);
        headers.append(SET_COOKIE, HeaderValue::from_static("one=1; Path=/"));
        headers.append(SET_COOKIE, HeaderValue::from_static("two=2; Path=/"));
        coalesce_cookies(&mut headers).unwrap();
        assert_eq!(headers.get_all(COOKIE).iter().count(), 1);
        assert_eq!(
            headers[COOKIE],
            "session=first; theme=dark; wordpress_test_cookie=WP%20Cookie%20check; session=last"
        );
        assert!(headers[COOKIE].is_sensitive());
        assert_eq!(headers.get_all(SET_COOKIE).iter().count(), 2);
        let once = headers.clone();
        coalesce_cookies(&mut headers).unwrap();
        assert_eq!(headers, once);
    }

    #[test]
    fn absent_or_single_cookie_is_unchanged() {
        let mut headers = HeaderMap::new();
        coalesce_cookies(&mut headers).unwrap();
        assert!(!headers.contains_key(COOKIE));
        headers.insert(COOKIE, HeaderValue::from_static("opaque=one,two; other=x"));
        let original = headers.clone();
        coalesce_cookies(&mut headers).unwrap();
        assert_eq!(headers, original);
    }

    #[test]
    fn cookie_values_are_not_parsed_or_decoded() {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_bytes(b"opaque=\x80").unwrap());
        headers.append(COOKIE, HeaderValue::from_static("encoded=%3B%20"));
        coalesce_cookies(&mut headers).unwrap();
        assert_eq!(headers[COOKIE].as_bytes(), b"opaque=\x80; encoded=%3B%20");
    }

    // K2: a huge header can't produce a log line the collector refuses.
    #[test]
    fn access_log_lines_stay_bounded() {
        let mut h = http::HeaderMap::new();
        h.insert(
            "x-big",
            HeaderValue::from_str(&"\"".repeat(700_000)).unwrap(),
        );
        for i in 0..100 {
            h.insert(
                http::HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        let logged = headers(&h);
        let map = logged.as_object().unwrap();
        assert!(map.len() <= LOG_HEADERS_MAX + 1);
        assert!(logged.to_string().len() < 64 * 1024 * 4);
        let line =
            log_line(json!({"request":{"headers":{"x":"y".repeat(400_000)}},"resp_headers":{}}));
        assert!(line.len() <= LOG_RECORD_MAX && line.contains("\"truncated\":true"));
        assert_eq!(
            clip("é".repeat(10), 5),
            format!("{}…[truncated]", "é".repeat(2))
        );
    }
    // K9: client-supplied address headers are removed; Cloudflare's survive from a trusted peer.
    // A route's client_ip_header is set to the resolved client.
    #[test]
    fn client_address_headers_follow_trust() {
        let mut spoofed = RequestHeader::build("GET", b"/", None).unwrap();
        for name in CLIENT_ADDRESS_HEADERS {
            spoofed.insert_header(*name, "6.6.6.6").unwrap();
        }
        let client: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        let mut untrusted = spoofed.clone();
        client_address_headers(
            &mut untrusted,
            false,
            "",
            client,
            "https",
            Some("app.example.com"),
        )
        .unwrap();
        for name in CLIENT_ADDRESS_HEADERS.iter().filter(|n| **n != "forwarded") {
            assert!(!untrusted.headers.contains_key(*name), "{name} kept");
        }
        assert_eq!(
            untrusted.headers["forwarded"],
            "for=203.0.113.7;proto=https;host=\"app.example.com\""
        );
        let mut trusted = spoofed.clone();
        client_address_headers(&mut trusted, true, "", client, "https", None).unwrap();
        assert_eq!(trusted.headers["cf-connecting-ip"], "203.0.113.7");
        assert_eq!(trusted.headers["cf-ray"], "6.6.6.6");
        assert!(!trusted.headers.contains_key("x-client-ip"));
        let mut v6 = RequestHeader::build("GET", b"/", None).unwrap();
        client_address_headers(
            &mut v6,
            false,
            "",
            "2001:db8::1".parse().unwrap(),
            "http",
            None,
        )
        .unwrap();
        assert_eq!(v6.headers["forwarded"], "for=\"[2001:db8::1]\";proto=http");
        // A route's client_ip_header is set from any peer, never the client's own value.
        let mut flagged = spoofed.clone();
        client_address_headers(
            &mut flagged,
            false,
            "CF-Connecting-IP",
            client,
            "https",
            None,
        )
        .unwrap();
        assert_eq!(flagged.headers["cf-connecting-ip"], "203.0.113.7");
        assert!(!flagged.headers.contains_key("cf-ray"));
        let mut flagged_v6 = RequestHeader::build("GET", b"/", None).unwrap();
        client_address_headers(
            &mut flagged_v6,
            false,
            "cf-connecting-ip",
            "2001:db8::1".parse().unwrap(),
            "http",
            None,
        )
        .unwrap();
        assert_eq!(flagged_v6.headers["cf-connecting-ip"], "2001:db8::1");
        let mut custom = RequestHeader::build("GET", b"/", None).unwrap();
        custom.insert_header("X-Client", "6.6.6.6").unwrap();
        client_address_headers(&mut custom, false, "X-Client", client, "http", None).unwrap();
        assert_eq!(custom.headers["x-client"], "203.0.113.7");
        let mut invalid = RequestHeader::build("GET", b"/", None).unwrap();
        client_address_headers(&mut invalid, false, "bad header", client, "http", None).unwrap();
        assert_eq!(invalid.headers.len(), 1, "only Forwarded");
    }

    // A stripped prefix route redirects its bare path to the slash form, so relative links
    // in the target's pages resolve under the prefix; other routes proxy it.
    #[test]
    fn bare_prefix_redirects_only_when_stripped() {
        let route = |path: &str, strip_path, exact| Route {
            hosts: vec!["app.example.com".into()],
            path: path.into(),
            upstreams: vec!["127.0.0.1:3000".into()],
            strip_path,
            exact,
            ..Default::default()
        };
        let state = State::new("test".into(), 443);
        state
            .apply(crate::proto::Snapshot {
                protocol_version: 1,
                revision: "a".repeat(64),
                routes: vec![
                    route("/health", true, true),
                    route("/api", true, false),
                    route("/docs", false, false),
                    route("", false, false),
                ],
                ..Default::default()
            })
            .unwrap();
        let c = state.config.load_full().unwrap();
        let at = |path: &str, query| {
            let r = c.route("app.example.com", path).unwrap();
            (r.path.clone(), slash_redirect(r, path, query))
        };
        assert_eq!(
            at("/api", Some("a=1&b=2")),
            ("/api".into(), Some("/api/?a=1&b=2".into()))
        );
        assert_eq!(at("/API", None), ("/api".into(), Some("/API/".into())));
        assert_eq!(at("/api/", Some("a=1")), ("/api".into(), None));
        assert_eq!(at("/api/x", None), ("/api".into(), None));
        assert_eq!(at("/docs", Some("a=1")), ("/docs".into(), None));
        assert_eq!(at("/docs/", None), ("/docs".into(), None));
        assert_eq!(at("/health", Some("a=1")), ("/health".into(), None));
        assert_eq!(at("/health/", None), ("".into(), None));
        assert_eq!(at("/apiculture", None), ("".into(), None));
        assert_eq!(at("/", None), ("".into(), None));
    }
}
