// Static sites served from a public S3 volume. A page host answers like a website, not like
// S3: the volume's objects get real content types, index files and clean URLs, with an
// optional SPA fallback and a `404.html`.

use crate::{
    proto::{PageSite, StorageBucket},
    s3::{Transfer, begin},
    state::{Config, State},
    storage_proto as sp,
};
use bytes::Bytes;
use pingora::{http::ResponseHeader, prelude::*};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_PATH: usize = 1024;
const DOMAIN_PROBE: &str = "/.well-known/angelbase/domain";
const MISS_TTL: Duration = Duration::from_secs(10);
const MISS_MAX: usize = 10_000;

pub async fn serve(
    state: &Arc<State>,
    config: &Arc<Config>,
    session: &mut Session,
    site: &PageSite,
    host: &str,
    tls: bool,
) -> Result<bool> {
    // The HTTPS readiness probe is answered on a custom hostname before anything else, even
    // while the page itself can't serve. The default address doesn't answer it.
    if let Some(domain_id) = config.page_domain(host)
        && session.req_header().uri.path() == DOMAIN_PROBE
    {
        return probe(state, session, tls, domain_id).await;
    }
    // The default address redirects to its verified custom domain, on every method.
    if !site.redirect_host.is_empty() && host.eq_ignore_ascii_case(&config.page_default_host(site))
    {
        let target = session
            .req_header()
            .uri
            .path_and_query()
            .map(|v| v.as_str())
            .unwrap_or("/");
        let location = format!("https://{}{target}", site.redirect_host);
        return redirect_308(state, session, tls, &location).await;
    }
    let method = session.req_header().method.clone();
    if method != http::Method::GET && method != http::Method::HEAD {
        return error(
            state,
            session,
            tls,
            405,
            crate::proxy::page_not_found(),
            "no-cache",
        )
        .await;
    }
    // The backend withholds a bucket while a page can't be served; a page that is still
    // marked available but has no bucket answers the same branded 503.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    if !site.available || config.snapshot.storage_expires_unix_ms <= now_ms {
        return unavailable(state, session, tls).await;
    }
    let Some(bucket) = config.bucket_for_volume(&site.volume_id) else {
        return unavailable(state, session, tls).await;
    };
    let raw = session.req_header().uri.path().to_string();
    let path = match normalize(&raw) {
        Ok(path) => path,
        Err(status) => {
            return error(
                state,
                session,
                tls,
                status,
                crate::proxy::page_not_found(),
                "no-cache",
            )
            .await;
        }
    };
    let head = method == http::Method::HEAD;
    let client_range = client_range(&session.req_header().headers, &method);
    let query = session.req_header().uri.query().map(str::to_string);
    for candidate in candidates(&path, site.spa) {
        let spa_index = matches!(candidate, Candidate::SpaIndex);
        let (key, storage_method, redirect) = match candidate {
            Candidate::Object(key) => (key, method.as_str().to_string(), None),
            Candidate::RedirectIfExists(key, location) => (key, "HEAD".to_string(), Some(location)),
            Candidate::SpaIndex => ("index.html".to_string(), method.as_str().to_string(), None),
        };
        let key = rooted(&site.root, &key);
        if miss(&site.page_id, &key) {
            continue;
        }
        let range = if spa_index || redirect.is_some() {
            None
        } else {
            client_range.as_deref()
        };
        let request = storage_request(
            bucket,
            &config.snapshot.storage_domain,
            &key,
            &storage_method,
            range,
        );
        let operation = if storage_method == "HEAD" {
            sp::Operation::OpHead
        } else {
            sp::Operation::OpGet
        };
        let opened = match open(state, bucket, request, operation).await {
            Ok(opened) => opened,
            Err(_) => {
                return error(
                    state,
                    session,
                    tls,
                    502,
                    crate::proxy::page_unavailable(),
                    "no-store",
                )
                .await;
            }
        };
        let (transfer, result) = match opened {
            Opened::Ready(ready) => *ready,
            Opened::Failed(404) => {
                record_miss(&site.page_id, &key);
                continue;
            }
            // normalize already refused unsafe paths, so a 400 here means the key is a
            // directory or sits under a file: not this candidate. It isn't cached, because
            // the same key can become a file on the next upload.
            Opened::Failed(400) => continue,
            Opened::Failed(status) => return map_error(state, session, tls, status).await,
        };
        match result.status {
            200 | 206 => {}
            404 => {
                record_miss(&site.page_id, &key);
                continue;
            }
            400 => continue,
            416 => {
                return range_not_satisfiable(state, session, tls, result.total_size).await;
            }
            status => return map_error(state, session, tls, status as u16).await,
        }
        if let Some(location) = redirect {
            let location = match &query {
                Some(query) => format!("{location}?{query}"),
                None => location,
            };
            return redirect_308(state, session, tls, &location).await;
        }
        let status = if spa_index { 200 } else { result.status as u16 };
        return respond(state, session, tls, transfer, result, &key, status).await;
    }
    // No candidate matched: serve the site's own 404 document when it has one.
    let not_found = rooted(&site.root, "404.html");
    if !miss(&site.page_id, &not_found) {
        let request = storage_request(
            bucket,
            &config.snapshot.storage_domain,
            &not_found,
            method.as_str(),
            None,
        );
        let operation = if head {
            sp::Operation::OpHead
        } else {
            sp::Operation::OpGet
        };
        match open(state, bucket, request, operation).await {
            Ok(Opened::Ready(ready)) => {
                let (transfer, result) = *ready;
                if result.status == 200 {
                    return respond(state, session, tls, transfer, result, "404.html", 404).await;
                }
                if result.status == 404 {
                    record_miss(&site.page_id, &not_found);
                } else if result.status != 400 {
                    return map_error(state, session, tls, result.status as u16).await;
                }
            }
            Ok(Opened::Failed(404)) => record_miss(&site.page_id, &not_found),
            Ok(Opened::Failed(400)) => {}
            Ok(Opened::Failed(status)) => {
                return map_error(state, session, tls, status).await;
            }
            Err(_) => {
                return error(
                    state,
                    session,
                    tls,
                    502,
                    crate::proxy::page_unavailable(),
                    "no-store",
                )
                .await;
            }
        }
    }
    error(
        state,
        session,
        tls,
        404,
        crate::proxy::page_not_found(),
        "no-cache",
    )
    .await
}

/// normalize decodes the path once, collapses slashes, refuses traversal and caps its length.
fn normalize(raw: &str) -> std::result::Result<String, u16> {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("%2f") || lower.contains("%5c") {
        return Err(400);
    }
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| 400u16)?;
    if decoded.contains('\0') {
        return Err(400);
    }
    let trailing = decoded.len() > 1 && decoded.ends_with('/');
    let mut out = String::from("/");
    let mut first = true;
    for segment in decoded.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return Err(400);
        }
        if !first {
            out.push('/');
        }
        out.push_str(segment);
        first = false;
    }
    if trailing && out != "/" {
        out.push('/');
    }
    if out.len() > MAX_PATH {
        return Err(414);
    }
    Ok(out)
}

/// extension is a path's last-segment extension: what follows its last dot when that dot
/// isn't the first character and the suffix has a letter. A dotted name such as `v1.2` is a
/// name, not an extension, so clean URLs work for it.
fn extension(path: &str) -> Option<&str> {
    let last = path.rsplit('/').next().unwrap_or("");
    let index = last.rfind('.')?;
    if index == 0 {
        return None;
    }
    let extension = &last[index + 1..];
    extension
        .bytes()
        .any(|byte| byte.is_ascii_alphabetic())
        .then_some(extension)
}

/// extensionless reports whether a path's last segment has no extension. A leading dot
/// doesn't count, so `/.well-known/x` is extensionless.
fn extensionless(path: &str) -> bool {
    extension(path).is_none()
}

#[derive(Debug, PartialEq, Eq)]
enum Candidate {
    Object(String),
    RedirectIfExists(String, String),
    SpaIndex,
}

fn candidates(path: &str, spa: bool) -> Vec<Candidate> {
    let mut out = Vec::new();
    let key = path.trim_start_matches('/');
    if path == "/" {
        out.push(Candidate::Object("index.html".into()));
    } else if path.ends_with('/') {
        out.push(Candidate::Object(format!("{key}index.html")));
    } else {
        out.push(Candidate::Object(key.to_string()));
        if extensionless(path) {
            out.push(Candidate::Object(format!("{key}.html")));
            out.push(Candidate::RedirectIfExists(
                format!("{key}/index.html"),
                format!("/{}/", encode_key(key)),
            ));
        }
    }
    if spa && extensionless(path) {
        out.push(Candidate::SpaIndex);
    }
    out
}

/// rooted is a candidate's key inside the page's root folder. The backend stores the root
/// without leading or trailing slashes, and the snapshot check refuses anything else.
fn rooted(root: &str, key: &str) -> String {
    if root.is_empty() {
        key.to_string()
    } else {
        format!("{root}/{key}")
    }
}

/// storage_request builds the runner request in the S3 host's shape: the bucket in the
/// authority, only a validated single range from the client, and no credentials.
fn storage_request(
    bucket: &StorageBucket,
    domain: &str,
    key: &str,
    method: &str,
    range: Option<&str>,
) -> sp::SignedRequest {
    sp::SignedRequest {
        method: method.to_string(),
        authority: format!("{}.{}.{}", bucket.name, bucket.namespace_slug, domain),
        escaped_path: format!("/{}", encode_key(key)),
        raw_query: String::new(),
        headers: range
            .map(|range| {
                vec![sp::Header {
                    name: "range".into(),
                    values: vec![range.into()],
                }]
            })
            .unwrap_or_default(),
    }
}

/// encode_key percent-encodes every byte over the unreserved set, keeping `/` as the
/// separator.
fn encode_key(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(key.len());
    for byte in key.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// client_range is the one range kproxy forwards: a GET with a single well-formed range and
/// no If-Range. The runner ignores If-Range, so passing both could send part of a newer file
/// to a client resuming an older one.
fn client_range(headers: &http::HeaderMap, method: &http::Method) -> Option<String> {
    if method != http::Method::GET || headers.contains_key("if-range") {
        return None;
    }
    headers
        .get("range")
        .and_then(|value| value.to_str().ok())
        .and_then(valid_range)
        .map(str::to_string)
}

/// valid_range accepts exactly what the runner's parser accepts: `bytes=N-M`, `bytes=N-`, or
/// `bytes=-N` with N > 0, decimal, and one range.
fn valid_range(value: &str) -> Option<&str> {
    let rest = value.strip_prefix("bytes=")?;
    if rest.contains(',') {
        return None;
    }
    let (first, last) = rest.split_once('-')?;
    // The runner parses signed 64-bit decimals and refuses an end of i64::MAX.
    let number = |text: &str| -> Option<i64> {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        text.parse().ok()
    };
    if first.is_empty() {
        let suffix = number(last)?;
        return (suffix > 0).then_some(value);
    }
    let start = number(first)?;
    if !last.is_empty() {
        let end = number(last)?;
        if end < start || end == i64::MAX {
            return None;
        }
    }
    Some(value)
}

enum Opened {
    Ready(Box<(Transfer, sp::Result)>),
    Failed(u16),
}

async fn open(
    state: &State,
    bucket: &StorageBucket,
    request: sp::SignedRequest,
    operation: sp::Operation,
) -> anyhow::Result<Opened> {
    let edge_id = crate::control::edge_id(state).unwrap_or_default();
    // A stream that can't be opened is an outage, like the S3 host's 503.
    let Ok(mut transfer) = Transfer::open(
        state,
        bucket,
        &edge_id,
        begin(bucket, request, operation, Vec::new()),
    )
    .await
    else {
        return Ok(Opened::Failed(503));
    };
    let admission = match transfer.recv().await?.body {
        Some(sp::storage_response::Body::Ready(admission)) => admission,
        // A refusal before admission is about the bucket, not the key: a runner whose policy
        // lags the snapshot answers NoSuchBucket, which must not read as a missing file.
        Some(sp::storage_response::Body::Result(result)) => {
            let status = match result.status.max(0) as u16 {
                404 => 503,
                status => status,
            };
            return Ok(Opened::Failed(status));
        }
        _ => anyhow::bail!("unexpected storage response"),
    };
    if admission.namespace_id != bucket.namespace_id
        || admission.volume_id != bucket.volume_id
        || admission.logs_account_id != bucket.logs_account_id
    {
        anyhow::bail!("storage admission mismatch");
    }
    match transfer.recv().await?.body {
        Some(sp::storage_response::Body::Result(result)) => {
            Ok(Opened::Ready(Box::new((transfer, result))))
        }
        _ => anyhow::bail!("missing storage result"),
    }
}

/// map_error answers a runner refusal for a candidate that won't be retried.
async fn map_error(state: &State, session: &mut Session, tls: bool, status: u16) -> Result<bool> {
    match status {
        400 => {
            error(
                state,
                session,
                tls,
                400,
                crate::proxy::page_not_found(),
                "no-cache",
            )
            .await
        }
        403 | 503 => unavailable(state, session, tls).await,
        _ => {
            error(
                state,
                session,
                tls,
                502,
                crate::proxy::page_unavailable(),
                "no-store",
            )
            .await
        }
    }
}

async fn range_not_satisfiable(
    state: &State,
    session: &mut Session,
    tls: bool,
    total_size: i64,
) -> Result<bool> {
    let mut header = ResponseHeader::build(416, Some(3))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Content-Range", format!("bytes */{total_size}"))?;
    header.insert_header("Content-Length", "0")?;
    session
        .write_response_header(Box::new(header), true)
        .await?;
    Ok(true)
}

async fn probe(state: &State, session: &mut Session, tls: bool, domain_id: &str) -> Result<bool> {
    let mut header = ResponseHeader::build(200, Some(4))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Content-Type", "text/plain; charset=utf-8")?;
    header.insert_header("Content-Length", domain_id.len().to_string())?;
    header.insert_header("Cache-Control", "no-store")?;
    let head = session.req_header().method == http::Method::HEAD;
    session
        .write_response_header(Box::new(header), head || domain_id.is_empty())
        .await?;
    if !head && !domain_id.is_empty() {
        session
            .write_response_body(Some(Bytes::copy_from_slice(domain_id.as_bytes())), true)
            .await?;
    }
    Ok(true)
}

async fn unavailable(state: &State, session: &mut Session, tls: bool) -> Result<bool> {
    error(
        state,
        session,
        tls,
        503,
        crate::proxy::page_unavailable(),
        "no-store",
    )
    .await
}

/// error writes a branded page, with no body for a HEAD.
async fn error(
    state: &State,
    session: &mut Session,
    tls: bool,
    status: u16,
    body: &str,
    cache: &str,
) -> Result<bool> {
    let mut header = ResponseHeader::build(status, Some(6))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Content-Type", "text/html; charset=utf-8")?;
    header.insert_header("Content-Length", body.len().to_string())?;
    header.insert_header("Cache-Control", cache)?;
    if status == 405 {
        header.insert_header("Allow", "GET, HEAD")?;
    }
    let head = session.req_header().method == http::Method::HEAD;
    session
        .write_response_header(Box::new(header), head || body.is_empty())
        .await?;
    if !head && !body.is_empty() {
        session
            .write_response_body(Some(Bytes::copy_from_slice(body.as_bytes())), true)
            .await?;
    }
    Ok(true)
}

async fn redirect_308(
    state: &State,
    session: &mut Session,
    tls: bool,
    location: &str,
) -> Result<bool> {
    let mut header = ResponseHeader::build(308, Some(4))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Location", location)?;
    header.insert_header("Content-Length", "0")?;
    session
        .write_response_header(Box::new(header), true)
        .await?;
    Ok(true)
}

/// respond writes a served object's headers (and body) after the conditional checks.
async fn respond(
    state: &State,
    session: &mut Session,
    tls: bool,
    transfer: Transfer,
    result: sp::Result,
    key: &str,
    status: u16,
) -> Result<bool> {
    let head = session.req_header().method == http::Method::HEAD;
    let content_type = content_type(key);
    let cache = cache_control(content_type, status);
    let headers = &session.req_header().headers;
    let if_none_match: Vec<&str> = headers
        .get_all("if-none-match")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    // A fallback 404 document is never "not modified": the client asked for another URL.
    let not_modified = status != 404
        && if !if_none_match.is_empty() {
            if_none_match
                .iter()
                .any(|header| etag_matches(header, &result.etag))
        } else {
            headers
                .get("if-modified-since")
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| not_modified_since(value, result.modified_unix_ms))
        };
    if not_modified {
        return write_not_modified(state, session, tls, &result, cache).await;
    }
    if result.status == 206
        && let Some(compression) = session
            .downstream_modules_ctx
            .get_mut::<pingora::modules::http::compression::ResponseCompression>(
        )
    {
        compression.adjust_level(0);
    }
    let mut header = ResponseHeader::build(status, Some(10))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Content-Type", content_type)?;
    header.insert_header("Cache-Control", cache)?;
    header.insert_header("Content-Length", result.size.to_string())?;
    header.insert_header("ETag", format!("\"{}\"", result.etag))?;
    if result.modified_unix_ms > 0 {
        header.insert_header(
            "Last-Modified",
            httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_millis(result.modified_unix_ms.max(0) as u64),
            ),
        )?;
    }
    header.insert_header("Accept-Ranges", "bytes")?;
    if result.status == 206 {
        header.insert_header(
            "Content-Range",
            format!(
                "bytes {}-{}/{}",
                result.offset,
                result.offset + result.size - 1,
                result.total_size
            ),
        )?;
    }
    session
        .write_response_header(Box::new(header), head || result.size == 0)
        .await?;
    if head || result.size == 0 {
        return Ok(true);
    }
    write_body(session, transfer, result.size).await?;
    Ok(true)
}

async fn write_not_modified(
    state: &State,
    session: &mut Session,
    tls: bool,
    result: &sp::Result,
    cache: &str,
) -> Result<bool> {
    let mut header = ResponseHeader::build(304, Some(4))?;
    crate::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("ETag", format!("\"{}\"", result.etag))?;
    if result.modified_unix_ms > 0 {
        header.insert_header(
            "Last-Modified",
            httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_millis(result.modified_unix_ms.max(0) as u64),
            ),
        )?;
    }
    header.insert_header("Cache-Control", cache)?;
    session
        .write_response_header(Box::new(header), true)
        .await?;
    Ok(true)
}

async fn write_body(session: &mut Session, mut transfer: Transfer, size: i64) -> Result<()> {
    let mut left = size;
    loop {
        match transfer.recv().await.map_err(|_| stream_error())?.body {
            Some(sp::storage_response::Body::Data(data)) => {
                left -= data.len() as i64;
                if left < 0 {
                    return Err(stream_error());
                }
                tokio::time::timeout(
                    Duration::from_secs(90),
                    session.write_response_body(Some(Bytes::from(data)), left == 0),
                )
                .await
                .map_err(|_| stream_error())??;
            }
            Some(sp::storage_response::Body::End(true)) => {
                if left != 0 {
                    return Err(stream_error());
                }
                return Ok(());
            }
            _ => return Err(stream_error()),
        }
    }
}

fn stream_error() -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(502), "storage stream unavailable")
}

/// etag_matches compares weakly: `W/` and quotes are ignored on both sides, and `*` matches.
fn etag_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        if part == "*" {
            return true;
        }
        part.strip_prefix("W/").unwrap_or(part).trim_matches('"') == etag
    })
}

fn not_modified_since(value: &str, modified_unix_ms: i64) -> bool {
    let Ok(since) = httpdate::parse_http_date(value) else {
        return false;
    };
    let since = since
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    since >= (modified_unix_ms.max(0) as u64) / 1000
}

fn content_type(key: &str) -> &'static str {
    let extension = extension(key).map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") | Some("mjs") | Some("cjs") => "text/javascript; charset=utf-8",
        Some("json") | Some("map") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("xml") => "application/xml; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("csv") => "text/csv; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("ico") => "image/x-icon",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("otf") => "font/otf",
        Some("wasm") => "application/wasm",
        Some("pdf") => "application/pdf",
        Some("mp4") => "video/mp4",
        Some("webm") => "video/webm",
        Some("mp3") => "audio/mpeg",
        Some("ogg") => "audio/ogg",
        Some("wav") => "audio/wav",
        Some("zip") => "application/zip",
        Some("gz") => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn cache_control(content_type: &str, status: u16) -> &'static str {
    if status >= 500 {
        "no-store"
    } else if status == 404 || content_type.starts_with("text/html") {
        "no-cache"
    } else {
        "public, max-age=60, must-revalidate"
    }
}

#[derive(Default)]
struct MissCache {
    entries: HashMap<(String, String), Instant>,
    /// order holds every insertion with its time, oldest first. An item whose time no longer
    /// matches `entries` is stale (expired or re-inserted) and is dropped without touching
    /// the map.
    order: VecDeque<((String, String), Instant)>,
}

impl MissCache {
    fn contains(&mut self, page: &str, key: &str, now: Instant) -> bool {
        let id = (page.to_string(), key.to_string());
        match self.entries.get(&id) {
            Some(at) if now.saturating_duration_since(*at) < MISS_TTL => true,
            Some(_) => {
                self.entries.remove(&id);
                false
            }
            None => false,
        }
    }

    fn insert(&mut self, page: &str, key: &str, now: Instant) {
        let id = (page.to_string(), key.to_string());
        self.entries.insert(id.clone(), now);
        self.order.push_back((id, now));
        // Insertions are in time order, so expired items sit at the front. Dropping them
        // bounds the queue to the last TTL's inserts.
        while let Some((_, at)) = self.order.front() {
            if now.saturating_duration_since(*at) < MISS_TTL {
                break;
            }
            self.pop_front();
        }
        while self.entries.len() > MISS_MAX && !self.order.is_empty() {
            self.pop_front();
        }
    }

    /// pop_front drops the oldest queue item and its map entry when the entry is still that
    /// insertion.
    fn pop_front(&mut self) {
        if let Some((old, at)) = self.order.pop_front()
            && self.entries.get(&old) == Some(&at)
        {
            self.entries.remove(&old);
        }
    }
}

static MISSES: OnceLock<Mutex<MissCache>> = OnceLock::new();

fn misses() -> &'static Mutex<MissCache> {
    MISSES.get_or_init(|| Mutex::new(MissCache::default()))
}

fn miss(page: &str, key: &str) -> bool {
    misses().lock().unwrap().contains(page, key, Instant::now())
}

fn record_miss(page: &str, key: &str) {
    misses().lock().unwrap().insert(page, key, Instant::now());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_normalize() {
        for (raw, want) in [
            ("/", "/"),
            ("//a", "/a"),
            ("/a//b", "/a/b"),
            ("/a/", "/a/"),
            ("/a//", "/a/"),
            ("/my%20dir", "/my dir"),
        ] {
            assert_eq!(normalize(raw), Ok(want.to_string()), "{raw}");
        }
        for (raw, status) in [
            ("/%2e%2e/x", 400),
            ("/a/%2E%2E", 400),
            ("/a%2Fb", 400),
            ("/a%2fb", 400),
            ("/a%5Cb", 400),
            ("/a%00b", 400),
            ("/a/../b", 400),
            ("/a/./b", 400),
            ("/%ff", 400),
        ] {
            assert_eq!(normalize(raw), Err(status), "{raw}");
        }
        let long = format!("/{}", "a".repeat(MAX_PATH));
        assert_eq!(normalize(&long), Err(414));
        let exact = format!("/{}", "a".repeat(MAX_PATH - 1));
        assert_eq!(normalize(&exact), Ok(exact));
    }

    #[test]
    fn extensions() {
        for path in [
            "/",
            "/about",
            "/a/",
            "/.well-known/x",
            "/v1.2/notes",
            "/.env",
            "/a.",
            "/docs/v1.2",
        ] {
            assert!(extensionless(path), "{path}");
        }
        for path in ["/app.js", "/a/b.min.css", "/v1.2/notes.txt", "/a.7z"] {
            assert!(!extensionless(path), "{path}");
        }
    }

    #[test]
    fn candidates_follow_the_tables() {
        use Candidate::*;
        assert_eq!(candidates("/", false), vec![Object("index.html".into())]);
        assert_eq!(
            candidates("/about", false),
            vec![
                Object("about".into()),
                Object("about.html".into()),
                RedirectIfExists("about/index.html".into(), "/about/".into()),
            ]
        );
        assert_eq!(
            candidates("/about/", false),
            vec![Object("about/index.html".into())]
        );
        assert_eq!(
            candidates("/app.css", false),
            vec![Object("app.css".into())]
        );
        assert_eq!(
            candidates("/docs/v1.2", false),
            vec![
                Object("docs/v1.2".into()),
                Object("docs/v1.2.html".into()),
                RedirectIfExists("docs/v1.2/index.html".into(), "/docs/v1.2/".into()),
            ]
        );
        // SPA adds the fallback after the real files.
        assert_eq!(
            candidates("/about", true),
            vec![
                Object("about".into()),
                Object("about.html".into()),
                RedirectIfExists("about/index.html".into(), "/about/".into()),
                SpaIndex,
            ]
        );
        assert_eq!(
            candidates("/settings/", true),
            vec![Object("settings/index.html".into()), SpaIndex]
        );
        assert_eq!(
            candidates("/missing.css", true),
            vec![Object("missing.css".into())]
        );
    }

    #[test]
    fn storage_requests_are_clean() {
        let bucket = StorageBucket {
            name: "data".into(),
            namespace_slug: "tenant".into(),
            ..Default::default()
        };
        let request = storage_request(
            &bucket,
            "s3.example.com",
            "my dir/a?b#c",
            "GET",
            Some("bytes=0-9"),
        );
        assert_eq!(request.method, "GET");
        assert_eq!(request.authority, "data.tenant.s3.example.com");
        assert_eq!(request.escaped_path, "/my%20dir/a%3Fb%23c");
        assert_eq!(request.raw_query, "");
        assert_eq!(request.headers.len(), 1);
        assert_eq!(request.headers[0].name, "range");
        assert_eq!(request.headers[0].values, vec!["bytes=0-9".to_string()]);
        let plain = storage_request(&bucket, "s3.example.com", "a", "HEAD", None);
        assert!(plain.headers.is_empty());
    }

    #[test]
    fn ranges_are_validated() {
        for good in ["bytes=0-9", "bytes=0-", "bytes=-5", "bytes=5-5"] {
            assert_eq!(valid_range(good), Some(good), "{good}");
        }
        for bad in [
            "bytes=",
            "bytes=a-",
            "bytes=5-3",
            "bytes=-0",
            "items=0-1",
            "bytes=0-1,4-5",
            "bytes= 0-1",
            "bytes=+1-2",
            "bytes=0-9223372036854775807",
            "bytes=0-9223372036854775808",
            "bytes=18446744073709551615-",
        ] {
            assert_eq!(valid_range(bad), None, "{bad}");
        }
        let mut headers = http::HeaderMap::new();
        headers.insert("range", "bytes=0-9".parse().unwrap());
        assert_eq!(
            client_range(&headers, &http::Method::GET),
            Some("bytes=0-9".to_string())
        );
        assert_eq!(client_range(&headers, &http::Method::HEAD), None);
        headers.insert("if-range", "\"etag\"".parse().unwrap());
        assert_eq!(client_range(&headers, &http::Method::GET), None);
    }

    #[test]
    fn content_types() {
        for (key, want) in [
            ("index.html", "text/html; charset=utf-8"),
            ("a/b.min.css", "text/css; charset=utf-8"),
            ("app.mjs", "text/javascript; charset=utf-8"),
            ("a.map", "application/json; charset=utf-8"),
            (
                "site.webmanifest",
                "application/manifest+json; charset=utf-8",
            ),
            ("icon.svg", "image/svg+xml"),
            ("font.woff2", "font/woff2"),
            ("a.wasm", "application/wasm"),
            ("noext", "application/octet-stream"),
            (".env", "application/octet-stream"),
            ("a.unknown", "application/octet-stream"),
            ("a.", "application/octet-stream"),
            ("DIR/INDEX.HTML", "text/html; charset=utf-8"),
        ] {
            assert_eq!(content_type(key), want, "{key}");
        }
    }

    #[test]
    fn validators_and_cache() {
        assert!(etag_matches("\"abc\"", "abc"));
        assert!(etag_matches("W/\"abc\"", "abc"));
        assert!(etag_matches("\"x\", W/\"abc\"", "abc"));
        assert!(etag_matches("*", "abc"));
        assert!(!etag_matches("\"abcd\"", "abc"));
        assert!(not_modified_since(
            "Wed, 21 Oct 2015 07:28:00 GMT",
            1_445_412_480_000
        ));
        assert!(!not_modified_since(
            "Wed, 21 Oct 2015 07:27:59 GMT",
            1_445_412_480_000
        ));
        assert!(!not_modified_since("not a date", 0));
        assert_eq!(cache_control("text/html; charset=utf-8", 200), "no-cache");
        assert_eq!(
            cache_control("text/css; charset=utf-8", 200),
            "public, max-age=60, must-revalidate"
        );
        assert_eq!(cache_control("text/css; charset=utf-8", 404), "no-cache");
        assert_eq!(cache_control("text/css; charset=utf-8", 503), "no-store");
    }

    #[test]
    fn redirect_locations_are_encoded() {
        assert_eq!(encode_key("my dir/a"), "my%20dir/a");
        assert_eq!(encode_key("a+b"), "a%2Bb");
        assert_eq!(encode_key("é"), "%C3%A9");
    }

    #[test]
    fn miss_cache_expires_and_evicts() {
        let now = Instant::now();
        let mut cache = MissCache::default();
        assert!(!cache.contains("page", "key", now));
        cache.insert("page", "key", now);
        assert!(cache.contains("page", "key", now + Duration::from_secs(9)));
        assert!(!cache.contains("page", "key", now + MISS_TTL));
        cache.insert("page", "other", now);
        for i in 0..MISS_MAX {
            cache.insert("page", &format!("fill{i}"), now);
        }
        assert!(!cache.contains("page", "key", now));
        assert!(cache.contains("page", &format!("fill{}", MISS_MAX - 1), now));
    }

    #[test]
    fn keys_sit_inside_the_root() {
        assert_eq!(rooted("", "index.html"), "index.html");
        assert_eq!(rooted("static", "index.html"), "static/index.html");
        assert_eq!(
            rooted("build/site", "docs/about.html"),
            "build/site/docs/about.html"
        );
    }

    #[test]
    fn miss_cache_queue_stays_bounded() {
        let start = Instant::now();
        let mut cache = MissCache::default();
        // One path missed again every TTL for a long time must not grow the queue.
        for round in 0..1000u64 {
            let now = start + MISS_TTL * round as u32;
            assert!(!cache.contains("page", "about", now));
            cache.insert("page", "about", now);
        }
        assert_eq!(cache.order.len(), 1);
        // A re-inserted key keeps its newer time when its old queue item is dropped.
        let mut cache = MissCache::default();
        cache.insert("page", "a", start);
        cache.insert("page", "a", start + Duration::from_secs(5));
        cache.insert("page", "b", start + MISS_TTL);
        assert!(cache.contains("page", "a", start + MISS_TTL));
    }

    #[test]
    fn redirects_encode_the_location() {
        assert_eq!(
            candidates("/my docs/é", false)[2],
            Candidate::RedirectIfExists("my docs/é/index.html".into(), "/my%20docs/%C3%A9/".into())
        );
    }
}
