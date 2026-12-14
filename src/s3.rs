use crate::{
    proto::StorageBucket,
    state::{Config, State},
    storage_proto::{self as sp, storage_client::StorageClient},
};
use bytes::Bytes;
use pingora::{http::ResponseHeader, prelude::*};
use serde::Deserialize;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Request,
    transport::{ClientTlsConfig, Endpoint},
};

const CONTROL_MAX: usize = 8 << 20;
const CHUNK: usize = 1 << 20;
pub fn is_host(config: &Config, host: &str) -> bool {
    let domain = &config.snapshot.storage_domain;
    !domain.is_empty()
        && (host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.')))
}
pub fn redact_uri(value: &str) -> String {
    let Some((path, query)) = value.split_once('?') else {
        return value.into();
    };
    let query = query
        .split('&')
        .map(|part| {
            let key = part.split('=').next().unwrap_or("");
            let decoded = percent_encoding::percent_decode_str(key)
                .decode_utf8_lossy()
                .to_lowercase();
            if matches!(
                decoded.as_str(),
                "x-amz-signature"
                    | "x-amz-credential"
                    | "x-amz-security-token"
                    | "signature"
                    | "awsaccesskeyid"
            ) {
                format!("{key}=REDACTED")
            } else {
                part.into()
            }
        })
        .collect::<Vec<String>>()
        .join("&");
    format!("{path}?{query}")
}
fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn date(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .unwrap_or_default()
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
fn bucket_key(config: &Config, host: &str, path: &str) -> Option<(String, String, String)> {
    let rest = host.strip_suffix(&format!(".{}", config.snapshot.storage_domain))?;
    let labels: Vec<_> = rest.split('.').collect();
    let decoded = percent_encoding::percent_decode_str(path.strip_prefix('/').unwrap_or(path))
        .decode_utf8()
        .ok()?;
    match labels.as_slice() {
        [namespace] => {
            let (bucket, key) = decoded.split_once('/').unwrap_or((&decoded, ""));
            Some((namespace.to_string(), bucket.into(), key.into()))
        }
        [bucket, namespace] => Some((
            namespace.to_string(),
            bucket.to_string(),
            decoded.into_owned(),
        )),
        _ => None,
    }
}
pub fn selected_bucket(config: &Config, host: &str, path: &str) -> Option<StorageBucket> {
    let (namespace, bucket, _) = bucket_key(config, host, path)?;
    config
        .snapshot
        .storage_buckets
        .iter()
        .find(|b| b.namespace_slug == namespace && b.name == bucket)
        .cloned()
}
fn operation(
    method: &str,
    key: &str,
    q: &std::collections::HashMap<String, String>,
    copy: bool,
) -> sp::Operation {
    use sp::Operation::*;
    match method {
        "GET" if q.contains_key("uploadId") => OpParts,
        "GET" if q.contains_key("uploads") && key.is_empty() => OpUploads,
        "GET" if key.is_empty() => OpList,
        "GET" => OpGet,
        "HEAD" => OpHead,
        "PUT" if q.contains_key("partNumber") && q.contains_key("uploadId") => {
            if copy {
                OpPartCopy
            } else {
                OpPart
            }
        }
        "PUT" => {
            if copy {
                OpCopy
            } else {
                OpPut
            }
        }
        "POST" if q.contains_key("uploads") && !key.is_empty() => OpMultipartCreate,
        "POST" if q.contains_key("uploadId") => OpMultipartComplete,
        "POST" if q.contains_key("delete") && key.is_empty() => OpDeleteMany,
        "DELETE" if q.contains_key("uploadId") => OpMultipartAbort,
        "DELETE" if !key.is_empty() => OpDelete,
        _ => OpUnspecified,
    }
}
fn metadata(session: &Session) -> sp::SignedRequest {
    let req = session.req_header();
    sp::SignedRequest {
        method: req.method.to_string(),
        authority: req
            .headers
            .get("host")
            .and_then(|s| s.to_str().ok())
            .map(str::to_string)
            .or_else(|| req.uri.authority().map(|s| s.as_str().to_string()))
            .unwrap_or_default(),
        escaped_path: req.uri.path().into(),
        raw_query: req.uri.query().unwrap_or("").into(),
        headers: req
            .headers
            .keys()
            .filter(|n| !n.as_str().starts_with("x-kproxy-"))
            .map(|name| sp::Header {
                name: name.to_string(),
                values: req
                    .headers
                    .get_all(name)
                    .iter()
                    .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
                    .collect(),
            })
            .collect(),
    }
}
pub async fn error(
    state: &State,
    session: &mut Session,
    tls: bool,
    status: u16,
    code: &str,
) -> Result<bool> {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{}</Code><Message>{}</Message></Error>",
        xml(code),
        xml(code)
    );
    response(
        state,
        session,
        tls,
        status,
        body.as_bytes(),
        "application/xml",
    )
    .await?;
    Ok(true)
}
async fn response(
    state: &State,
    session: &mut Session,
    tls: bool,
    status: u16,
    body: &[u8],
    kind: &str,
) -> Result<()> {
    let mut header = ResponseHeader::build(status, Some(8))?;
    super::proxy::defaults(state, &mut header, tls)?;
    header.insert_header("Content-Type", kind)?;
    header.insert_header("Content-Length", body.len().to_string())?;
    let head = session.req_header().method == http::Method::HEAD;
    session
        .write_response_header(Box::new(header), head || body.is_empty())
        .await?;
    if !head && !body.is_empty() {
        session
            .write_response_body(Some(Bytes::copy_from_slice(body)), true)
            .await?
    }
    Ok(())
}
async fn channel(state: &State, endpoint: &str) -> anyhow::Result<tonic::transport::Channel> {
    let mut channels = state.storage_clients.lock().unwrap();
    if let Some(channel) = channels.get(endpoint) {
        return Ok(channel.clone());
    }
    let url = if endpoint.contains("://") {
        endpoint.to_string()
    } else {
        format!("http://{endpoint}")
    };
    let uri: http::Uri = url.parse()?;
    let ip: std::net::IpAddr = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("missing runner host"))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()?;
    anyhow::ensure!(
        match ip {
            std::net::IpAddr::V4(ip) => ip.is_private() || ip.is_loopback(),
            std::net::IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback(),
        },
        "runner endpoint must be private"
    );
    let mut ep = Endpoint::from_shared(url)?
        .connect_timeout(Duration::from_secs(3))
        .http2_keep_alive_interval(Duration::from_secs(30));
    if uri.scheme_str() == Some("https") {
        ep = ep.tls_config(ClientTlsConfig::new().with_native_roots())?;
    } else {
        anyhow::ensure!(uri.scheme_str() == Some("http"), "invalid runner scheme")
    }
    let channel = ep.connect_lazy();
    channels.insert(endpoint.to_string(), channel.clone());
    Ok(channel)
}
pub(crate) struct Transfer {
    tx: tokio::sync::mpsc::Sender<sp::StorageRequest>,
    rx: tonic::Streaming<sp::StorageResponse>,
}
impl Transfer {
    pub(crate) async fn open(
        state: &State,
        bucket: &StorageBucket,
        edge_id: &str,
        begin: sp::Begin,
    ) -> anyhow::Result<Self> {
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        tx.send(sp::StorageRequest {
            body: Some(sp::storage_request::Body::Begin(begin)),
        })
        .await?;
        let mut request = Request::new(ReceiverStream::new(rx));
        request.metadata_mut().insert("x-edge-id", edge_id.parse()?);
        request.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", bucket.edge_token).parse()?,
        );
        let rx = tokio::time::timeout(
            Duration::from_secs(5),
            StorageClient::new(channel(state, &bucket.endpoint).await?)
                .max_decoding_message_size(CONTROL_MAX + 131072)
                .execute(request),
        )
        .await??
        .into_inner();
        Ok(Self { tx, rx })
    }
    async fn send(&mut self, body: sp::storage_request::Body) -> anyhow::Result<()> {
        match tokio::time::timeout(
            Duration::from_secs(90),
            self.tx.send(sp::StorageRequest { body: Some(body) }),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Err(_) => anyhow::bail!("storage request stream stalled"),
            Ok(Err(_)) => {
                // A runner may reject an upload before consuming its body (for example,
                // quota exhaustion). Preserve that response when the sender closes.
                if let Ok(Ok(sp::StorageResponse {
                    body: Some(sp::storage_response::Body::Result(result)),
                })) = tokio::time::timeout(Duration::from_secs(3), self.recv()).await
                    && result.status >= 400
                {
                    return Err(RemoteFailure(result.status as u16).into());
                }
                anyhow::bail!("storage request stream closed")
            }
        }
    }
    pub(crate) async fn recv(&mut self) -> anyhow::Result<sp::StorageResponse> {
        tokio::time::timeout(Duration::from_secs(90), self.rx.message())
            .await??
            .ok_or_else(|| anyhow::anyhow!("incomplete storage response"))
    }
}
pub(crate) fn begin(
    bucket: &StorageBucket,
    request: sp::SignedRequest,
    op: sp::Operation,
    control: Vec<u8>,
) -> sp::Begin {
    sp::Begin {
        protocol_version: 1,
        runner_id: bucket.runner_id.clone(),
        instance_id: bucket.instance_id.clone(),
        request: Some(request),
        operation: op as i32,
        control_xml: control,
    }
}
async fn read_body(session: &mut Session) -> Result<Option<Bytes>> {
    tokio::time::timeout(Duration::from_secs(90), session.read_request_body())
        .await
        .map_err(|_| Error::explain(ErrorType::HTTPStatus(408), "storage request body stalled"))?
}
#[derive(Debug)]
struct RemoteFailure(u16);
impl std::fmt::Display for RemoteFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "runner rejected storage request")
    }
}
impl std::error::Error for RemoteFailure {}
fn transfer_error(error: anyhow::Error) -> Box<Error> {
    match error.downcast_ref::<RemoteFailure>() {
        Some(remote) => Error::explain(
            ErrorType::HTTPStatus(remote.0),
            "runner rejected storage request",
        ),
        None => rpc_error(),
    }
}
fn rpc_error() -> Box<Error> {
    Error::explain(ErrorType::HTTPStatus(502), "storage stream unavailable")
}

pub async fn serve(
    state: &Arc<State>,
    config: &Arc<Config>,
    session: &mut Session,
    host: &str,
    tls: bool,
) -> Result<(bool, Option<StorageBucket>)> {
    use sp::Operation::*;
    let selected = bucket_key(config, host, session.req_header().uri.path());
    let Some((namespace, bucket_name, key)) = selected else {
        return Ok((error(state, session, tls, 404, "NoSuchBucket").await?, None));
    };
    let signing = metadata(session);
    let q: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(signing.raw_query.as_bytes())
            .into_owned()
            .collect();
    if config.snapshot.storage_expires_unix_ms
        <= SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64
    {
        return Ok((
            error(state, session, tls, 503, "ServiceUnavailable").await?,
            None,
        ));
    }
    if bucket_name.is_empty() && signing.method == "GET" && signing.escaped_path == "/" {
        match super::control::list_buckets(state, &signing).await {
            Ok(result) if result.status == 200 => {
                let mut body = String::from("<ListAllMyBucketsResult><Buckets>");
                for b in result.buckets {
                    body.push_str(&format!(
                        "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>",
                        xml(&b.name),
                        date(b.created_unix_ms)
                    ))
                }
                body.push_str("</Buckets></ListAllMyBucketsResult>");
                response(state, session, tls, 200, body.as_bytes(), "application/xml").await?;
                return Ok((
                    true,
                    Some(StorageBucket {
                        namespace_id: result.namespace_id,
                        logs_account_id: result.logs_account_id,
                        ..Default::default()
                    }),
                ));
            }
            Ok(result) => {
                return Ok((
                    error(state, session, tls, result.status as u16, &result.code).await?,
                    None,
                ));
            }
            Err(_) => {
                return Ok((
                    error(state, session, tls, 503, "ServiceUnavailable").await?,
                    None,
                ));
            }
        }
    }
    let Some(bucket) = config
        .snapshot
        .storage_buckets
        .iter()
        .find(|b| b.namespace_slug == namespace && b.name == bucket_name)
        .cloned()
    else {
        return Ok((error(state, session, tls, 404, "NoSuchBucket").await?, None));
    };
    let copy = session
        .req_header()
        .headers
        .contains_key("x-amz-copy-source");
    let op = operation(&signing.method, &key, &q, copy);
    if op == OpUnspecified {
        return Ok((
            error(state, session, tls, 405, "MethodNotAllowed").await?,
            Some(bucket),
        ));
    }
    let mut control = Vec::new();
    // Held until the request finishes: the bytes this request may buffer (K4).
    let mut _control_budget = None;
    if matches!(op, OpDeleteMany | OpMultipartComplete) {
        // These are never anonymous, so an unsigned one is refused before its body is read.
        let headers = &session.req_header().headers;
        let signed = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 "))
            || q.contains_key("X-Amz-Signature");
        if !signed {
            return Ok((
                error(state, session, tls, 403, "AccessDenied").await?,
                Some(bucket),
            ));
        }
        let Some(length) = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok())
        else {
            return Ok((
                error(state, session, tls, 411, "MissingContentLength").await?,
                Some(bucket),
            ));
        };
        if length > CONTROL_MAX {
            return Ok((
                error(state, session, tls, 400, "MalformedXML").await?,
                Some(bucket),
            ));
        }
        // The body is buffered, then copied into the runner request: count it twice.
        let permits = (length * 2).max(1) as u32;
        match tokio::time::timeout(
            std::time::Duration::from_secs(1),
            state.control_budget.clone().acquire_many_owned(permits),
        )
        .await
        {
            Ok(Ok(permit)) => _control_budget = Some(permit),
            _ => {
                return Ok((
                    error(state, session, tls, 503, "SlowDown").await?,
                    Some(bucket),
                ));
            }
        }
        while let Some(data) = read_body(session).await? {
            if control.len() + data.len() > length {
                return Ok((
                    error(state, session, tls, 400, "MalformedXML").await?,
                    Some(bucket),
                ));
            }
            control.extend_from_slice(&data)
        }
    }
    let edge_id = super::control::edge_id(state).unwrap_or_default();
    let mut transfer = match Transfer::open(
        state,
        &bucket,
        &edge_id,
        begin(&bucket, signing.clone(), op, control.clone()),
    )
    .await
    {
        Ok(t) => t,
        Err(_) => {
            return Ok((
                error(state, session, tls, 503, "ServiceUnavailable").await?,
                Some(bucket),
            ));
        }
    };
    let admission = match transfer.recv().await {
        Ok(sp::StorageResponse {
            body: Some(sp::storage_response::Body::Ready(a)),
        }) => a,
        Ok(sp::StorageResponse {
            body: Some(sp::storage_response::Body::Result(result)),
        }) => {
            return Ok((
                error(state, session, tls, result.status as u16, &result.code).await?,
                Some(bucket),
            ));
        }
        _ => {
            return Ok((
                error(state, session, tls, 502, "InternalError").await?,
                Some(bucket),
            ));
        }
    };
    if admission.namespace_id != bucket.namespace_id
        || admission.volume_id != bucket.volume_id
        || admission.logs_account_id != bucket.logs_account_id
    {
        return Ok((
            error(state, session, tls, 502, "InternalError").await?,
            Some(bucket),
        ));
    }
    if !matches!(op, OpList | OpHead | OpGet | OpParts | OpUploads) {
        if !admission.action.is_empty() && super::activity::enqueue(&admission).await.is_err() {
            return Ok((
                error(state, session, tls, 503, "SlowDown").await?,
                Some(bucket),
            ));
        }
        transfer
            .send(sp::storage_request::Body::Execute(true))
            .await
            .map_err(transfer_error)?;
    }
    if copy {
        let source_raw = session
            .req_header()
            .headers
            .get("x-amz-copy-source")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("");
        let source = percent_encoding::percent_decode_str(
            source_raw
                .trim_start_matches('/')
                .split('?')
                .next()
                .unwrap_or(""),
        )
        .decode_utf8_lossy();
        let source_name = source.split('/').next().unwrap_or("");
        let source_bucket = config
            .snapshot
            .storage_buckets
            .iter()
            .find(|b| b.namespace_id == bucket.namespace_id && b.name == source_name);
        if let Some(source_bucket) = source_bucket.filter(|b| b.runner_id != bucket.runner_id) {
            let mut source_transfer = Transfer::open(
                state,
                source_bucket,
                &edge_id,
                begin(source_bucket, signing, OpCopySource, Vec::new()),
            )
            .await
            .map_err(|_| rpc_error())?;
            let ready = source_transfer.recv().await.map_err(|_| rpc_error())?;
            match ready.body {
                Some(sp::storage_response::Body::Ready(ref a))
                    if a.namespace_id == source_bucket.namespace_id
                        && a.volume_id == source_bucket.volume_id => {}
                Some(sp::storage_response::Body::Result(ref result)) => {
                    return Ok((
                        error(state, session, tls, result.status as u16, &result.code).await?,
                        Some(bucket),
                    ));
                }
                _ => return Err(rpc_error()),
            }
            let header = source_transfer.recv().await.map_err(|_| rpc_error())?;
            match header.body {
                Some(sp::storage_response::Body::Result(ref result)) if result.status < 400 => {}
                Some(sp::storage_response::Body::Result(ref result)) => {
                    return Ok((
                        error(state, session, tls, result.status as u16, &result.code).await?,
                        Some(bucket),
                    ));
                }
                _ => return Err(rpc_error()),
            }
            loop {
                match source_transfer.recv().await.map_err(|_| rpc_error())?.body {
                    Some(sp::storage_response::Body::Data(data)) => transfer
                        .send(sp::storage_request::Body::Data(data))
                        .await
                        .map_err(transfer_error)?,
                    Some(sp::storage_response::Body::End(true)) => {
                        transfer
                            .send(sp::storage_request::Body::End(true))
                            .await
                            .map_err(transfer_error)?;
                        break;
                    }
                    _ => return Err(rpc_error()),
                }
            }
        }
    } else if matches!(op, OpPut | OpPart) {
        while let Some(data) = read_body(session).await? {
            for chunk in data.chunks(CHUNK) {
                transfer
                    .send(sp::storage_request::Body::Data(chunk.to_vec()))
                    .await
                    .map_err(transfer_error)?
            }
        }
        transfer
            .send(sp::storage_request::Body::End(true))
            .await
            .map_err(transfer_error)?;
    }
    let result = match transfer.recv().await.map_err(|_| rpc_error())?.body {
        Some(sp::storage_response::Body::Result(r)) => r,
        _ => return Err(rpc_error()),
    };
    if result.status >= 400 {
        if result.status == 416 {
            let mut h = ResponseHeader::build(416, Some(3))?;
            h.insert_header("Content-Range", format!("bytes */{}", result.total_size))?;
            h.insert_header("Content-Length", "0")?;
            super::proxy::defaults(state, &mut h, tls)?;
            session.write_response_header(Box::new(h), true).await?;
            return Ok((true, Some(bucket)));
        }
        return Ok((
            error(state, session, tls, result.status as u16, &result.code).await?,
            Some(bucket),
        ));
    }
    if result.status == 304 {
        let mut h = ResponseHeader::build(304, Some(4))?;
        super::proxy::defaults(state, &mut h, tls)?;
        h.insert_header("ETag", format!("\"{}\"", result.etag))?;
        session.write_response_header(Box::new(h), true).await?;
    } else if op == OpGet {
        let mut h = ResponseHeader::build(result.status as u16, Some(8))?;
        super::proxy::defaults(state, &mut h, tls)?;
        h.insert_header("Content-Length", result.size.to_string())?;
        h.insert_header("Content-Type", "application/octet-stream")?;
        h.insert_header("Accept-Ranges", "bytes")?;
        h.insert_header("ETag", format!("\"{}\"", result.etag))?;
        h.insert_header(
            "Last-Modified",
            httpdate::fmt_http_date(
                UNIX_EPOCH + Duration::from_millis(result.modified_unix_ms.max(0) as u64),
            ),
        )?;
        if result.status == 206 {
            h.insert_header(
                "Content-Range",
                format!(
                    "bytes {}-{}/{}",
                    result.offset,
                    result.offset + result.size - 1,
                    result.total_size
                ),
            )?
        }
        session
            .write_response_header(Box::new(h), result.size == 0)
            .await?;
        let mut left = result.size;
        loop {
            match transfer.recv().await.map_err(|_| rpc_error())?.body {
                Some(sp::storage_response::Body::Data(data)) => {
                    left -= data.len() as i64;
                    if left < 0 {
                        return Err(rpc_error());
                    };
                    tokio::time::timeout(
                        Duration::from_secs(90),
                        session.write_response_body(Some(Bytes::from(data)), left == 0),
                    )
                    .await
                    .map_err(|_| rpc_error())??
                }
                Some(sp::storage_response::Body::End(true)) => {
                    if left != 0 {
                        return Err(rpc_error());
                    };
                    break;
                }
                _ => return Err(rpc_error()),
            }
        }
    } else if op == OpHead {
        let mut h = ResponseHeader::build(200, Some(6))?;
        super::proxy::defaults(state, &mut h, tls)?;
        h.insert_header("Content-Length", result.size.to_string())?;
        h.insert_header("ETag", format!("\"{}\"", result.etag))?;
        h.insert_header("Accept-Ranges", "bytes")?;
        if result.modified_unix_ms > 0 {
            h.insert_header(
                "Last-Modified",
                httpdate::fmt_http_date(
                    UNIX_EPOCH + Duration::from_millis(result.modified_unix_ms as u64),
                ),
            )?
        }
        session.write_response_header(Box::new(h), true).await?;
    } else {
        let body = result_xml(op, &bucket_name, &key, &q, &control, &result);
        let status = if matches!(op, OpDelete | OpMultipartAbort) {
            204
        } else {
            200
        };
        if matches!(op, OpPut | OpPart) {
            let mut h = ResponseHeader::build(status, Some(5))?;
            super::proxy::defaults(state, &mut h, tls)?;
            h.insert_header("Content-Length", "0")?;
            if !result.etag.is_empty() {
                h.insert_header("ETag", format!("\"{}\"", result.etag))?
            }
            session.write_response_header(Box::new(h), true).await?;
        } else {
            response(
                state,
                session,
                tls,
                status,
                body.as_bytes(),
                "application/xml",
            )
            .await?
        }
    }
    Ok((true, Some(bucket)))
}
#[derive(Deserialize, Default)]
struct DeleteRequest {
    #[serde(rename = "Object", default)]
    objects: Vec<DeleteObject>,
    #[serde(rename = "Quiet", default)]
    quiet: bool,
}
#[derive(Deserialize)]
struct DeleteObject {
    #[serde(rename = "Key")]
    key: String,
}
fn result_xml(
    op: sp::Operation,
    bucket: &str,
    key: &str,
    q: &std::collections::HashMap<String, String>,
    control: &[u8],
    r: &sp::Result,
) -> String {
    use sp::Operation::*;
    let param = |name: &str| xml(q.get(name).map(String::as_str).unwrap_or(""));
    let limit = |name: &str| {
        q.get(name)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1000)
            .min(1000)
    };
    match op {
        OpList => {
            let v2 = q.get("list-type").is_some_and(|v| v == "2");
            let mut out = format!(
                "<ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><Delimiter>{}</Delimiter><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>",
                xml(bucket),
                xml(q.get("prefix").map(String::as_str).unwrap_or("")),
                xml(q.get("delimiter").map(String::as_str).unwrap_or("")),
                limit("max-keys"),
                !r.next.is_empty()
            );
            if v2 {
                out.push_str(&format!("<KeyCount>{}</KeyCount>", r.entries.len()));
                if !r.next.is_empty() {
                    out.push_str(&format!(
                        "<NextContinuationToken>{}</NextContinuationToken>",
                        xml(&r.next)
                    ));
                }
            } else {
                out.push_str(&format!("<Marker>{}</Marker>", param("marker")));
                if !r.next.is_empty() {
                    out.push_str(&format!("<NextMarker>{}</NextMarker>", xml(&r.next)));
                }
            }
            for e in &r.entries {
                if e.r#type == "prefix" {
                    out.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        xml(&e.name)
                    ))
                } else {
                    out.push_str(&format!("<Contents><Key>{}</Key><Size>{}</Size><LastModified>{}</LastModified></Contents>",xml(&e.name),e.size,date(e.modified_unix_ms)))
                }
            }
            out.push_str("</ListBucketResult>");
            out
        }
        OpPartCopy => format!(
            "<CopyPartResult><ETag>&quot;{}&quot;</ETag><LastModified>{}</LastModified></CopyPartResult>",
            xml(&r.etag),
            date(r.modified_unix_ms)
        ),
        OpCopy => format!(
            "<CopyObjectResult><ETag>&quot;{}&quot;</ETag></CopyObjectResult>",
            xml(&r.etag)
        ),
        OpMultipartCreate => format!(
            "<InitiateMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
            xml(bucket),
            xml(key),
            xml(&r.upload_id)
        ),
        OpMultipartComplete => format!(
            "<CompleteMultipartUploadResult><Bucket>{}</Bucket><Key>{}</Key><ETag>&quot;{}&quot;</ETag></CompleteMultipartUploadResult>",
            xml(bucket),
            xml(key),
            xml(&r.etag)
        ),
        OpParts => {
            let marker = q
                .get("part-number-marker")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let mut out = format!(
                "<ListPartsResult><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><PartNumberMarker>{marker}</PartNumberMarker><MaxParts>{}</MaxParts><IsTruncated>{}</IsTruncated>",
                xml(bucket),
                xml(key),
                param("uploadId"),
                limit("max-parts"),
                !r.next.is_empty()
            );
            if !r.next.is_empty() {
                out.push_str(&format!(
                    "<NextPartNumberMarker>{}</NextPartNumberMarker>",
                    xml(&r.next)
                ));
            }
            for part in &r.parts {
                out.push_str(&format!("<Part><PartNumber>{}</PartNumber><ETag>&quot;{}&quot;</ETag><Size>{}</Size><LastModified>{}</LastModified></Part>",part.number,xml(&part.etag),part.size,date(part.modified_unix_ms)));
            }
            out.push_str("</ListPartsResult>");
            out
        }
        OpUploads => {
            let mut out = format!(
                "<ListMultipartUploadsResult><Bucket>{}</Bucket><KeyMarker>{}</KeyMarker><UploadIdMarker>{}</UploadIdMarker><Prefix>{}</Prefix><Delimiter>{}</Delimiter><MaxUploads>{}</MaxUploads><IsTruncated>{}</IsTruncated>",
                xml(bucket),
                param("key-marker"),
                param("upload-id-marker"),
                param("prefix"),
                param("delimiter"),
                limit("max-uploads"),
                !r.next.is_empty()
            );
            if !r.next.is_empty() {
                out.push_str(&format!(
                    "<NextKeyMarker>{}</NextKeyMarker><NextUploadIdMarker>{}</NextUploadIdMarker>",
                    xml(&r.next),
                    xml(&r.upload_id)
                ));
            }
            for entry in &r.entries {
                if entry.r#type == "prefix" {
                    out.push_str(&format!(
                        "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>",
                        xml(&entry.name)
                    ));
                } else {
                    out.push_str(&format!("<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiated>{}</Initiated></Upload>",xml(&entry.name),xml(&entry.r#type),date(entry.modified_unix_ms)));
                }
            }
            out.push_str("</ListMultipartUploadsResult>");
            out
        }
        OpDeleteMany => {
            let request: DeleteRequest = quick_xml::de::from_reader(control).unwrap_or_default();
            let mut out = String::from("<DeleteResult>");
            for object in request.objects {
                if let Some(e) = r.entries.iter().find(|e| e.name == object.key) {
                    out.push_str(&format!("<Error><Key>{}</Key><Code>InternalError</Code><Message>{}</Message></Error>",xml(&e.name),xml(&e.r#type)))
                } else if !request.quiet {
                    out.push_str(&format!(
                        "<Deleted><Key>{}</Key></Deleted>",
                        xml(&object.key)
                    ))
                }
            }
            out.push_str("</DeleteResult>");
            out
        }
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn presigned_urls_are_redacted() {
        let value = redact_uri(
            "https://files.example/key?X-Amz-Signat%75re=secret&X-Amz-Credential=key%2Fdate&X-Amz-Security-Token=token&partNumber=1",
        );
        assert!(
            !value.contains("secret") && !value.contains("key%2Fdate") && !value.contains("=token")
        );
        assert!(value.contains("partNumber=1"));
        assert_eq!(
            redact_uri("/a?Signature=secret&AWSAccessKeyId=key"),
            "/a?Signature=REDACTED&AWSAccessKeyId=REDACTED"
        );
    }
}
