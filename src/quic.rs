use crate::{
    Options,
    state::{State, TlsResolver},
};
use anyhow::Result;
use bytes::{Buf, Bytes};
use http_body_util::BodyExt;
use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

struct UploadGuard(futures_util::stream::AbortHandle);
impl Drop for UploadGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

// Pingora does not yet accept HTTP/3 streams directly. A bounded streaming
// bridge keeps its routing, header, compression and logging pipeline shared.
pub async fn run(
    state: Arc<State>,
    options: Options,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    if let Err(e) = serve(state.clone(), options, &mut stop).await {
        eprintln!("kproxy HTTP/3 listener failed: {e}");
    }
    state.quic_ready.store(false, Ordering::Release);
}
async fn serve(
    state: Arc<State>,
    options: Options,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TlsResolver(state.clone())));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // Leave early data disabled: application requests must not become replayable.
    let config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)?,
    ));
    let socket = socket2::Socket::new(
        if options.quic.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        },
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    if options.quic.is_ipv6() {
        socket.set_only_v6(false)?;
    }
    socket.bind(&options.quic.into())?;
    socket.set_nonblocking(true)?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket.into(),
        Arc::new(quinn::TokioRuntime),
    )?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .build()?;
    state.quic_ready.store(true, Ordering::Release);
    loop {
        tokio::select! {
         _=stop.changed()=>break,
         incoming=endpoint.accept()=>{
          let Some(incoming)=incoming else {break};
          tokio::spawn(connection(incoming,state.clone(),client.clone(),options.bridge));
         }
        }
    }
    // Stop accepting, then let requests on established connections finish. Force
    // closure after the drain deadline rather than retaining a process forever.
    endpoint.set_server_config(None);
    if tokio::time::timeout(Duration::from_secs(15), endpoint.wait_idle())
        .await
        .is_err()
    {
        endpoint.close(0u32.into(), b"shutdown");
    }
    Ok(())
}
async fn connection(
    incoming: quinn::Incoming,
    state: Arc<State>,
    client: reqwest::Client,
    bridge: SocketAddr,
) {
    let Ok(connection) = incoming.await else {
        return;
    };
    let sni = connection
        .handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|d| d.server_name)
        .unwrap_or_default();
    let Ok(mut h3) =
        h3::server::Connection::new(h3_quinn::Connection::new(connection.clone())).await
    else {
        return;
    };
    state
        .metrics
        .quic_connections
        .fetch_add(1, Ordering::Relaxed);
    while let Ok(Some(resolver)) = h3.accept().await {
        let state = state.clone();
        let client = client.clone();
        let peer = connection.remote_address();
        let sni = sni.clone();
        tokio::spawn(async move {
            let Ok((request, stream)) = resolver.resolve_request().await else {
                return;
            };
            if let Err(error) = forward(request, stream, state, client, bridge, peer, sni).await {
                eprintln!("kproxy HTTP/3 stream failed: {error}");
            }
        });
    }
    state
        .metrics
        .quic_connections
        .fetch_sub(1, Ordering::Relaxed);
}
async fn forward(
    request: http::Request<()>,
    stream: Stream,
    state: Arc<State>,
    client: reqwest::Client,
    bridge: SocketAddr,
    peer: SocketAddr,
    sni: String,
) -> Result<()> {
    let (mut sender, receiver) = stream.split();
    let (parts, _) = request.into_parts();
    let host = parts
        .uri
        .authority()
        .map(|a| a.as_str())
        .unwrap_or("")
        .to_string();
    let uri = parts
        .uri
        .path_and_query()
        .map(|s| s.as_str())
        .unwrap_or("/");
    let url = format!("http://{bridge}{uri}");
    // Pull HTTP/3 frames only when the bridge is ready to write. No per-stream
    // upload task or intermediate queue. Preserve trailers and propagate resets.
    let frames = futures_util::stream::try_unfold(Some(receiver), |receiver| async move {
        let Some(mut receiver) = receiver else {
            return Ok::<_, h3::error::StreamError>(None);
        };
        let data = receiver.recv_data().await?;
        if let Some(mut data) = data {
            let bytes = data.copy_to_bytes(data.remaining());
            return Ok(Some((http_body::Frame::data(bytes), Some(receiver))));
        }
        Ok(receiver
            .recv_trailers()
            .await?
            .map(|t| (http_body::Frame::trailers(t), None)))
    });
    let (frames, abort) = futures_util::stream::abortable(frames);
    // A response can finish before the request has finished uploading.
    let _upload = UploadGuard(abort);
    let mut headers = parts.headers;
    crate::proxy::coalesce_cookies(&mut headers)?;
    for name in [
        "connection",
        "transfer-encoding",
        "x-kproxy-token",
        "x-kproxy-peer",
        "x-kproxy-tls",
    ] {
        headers.remove(name);
    }
    let metadata = serde_json::json!({"version":772,"proto":"h3","server_name":sni});
    let result = client
        .request(parts.method, url)
        .headers(headers)
        .header("Host", host)
        .header("x-kproxy-token", &state.bridge_token)
        .header("x-kproxy-peer", peer.to_string())
        .header("x-kproxy-tls", metadata.to_string())
        .body(reqwest::Body::wrap(http_body_util::StreamBody::new(frames)))
        .send()
        .await;
    let response = match result {
        Ok(response) => response,
        Err(_) => {
            let body = crate::proxy::unavailable();
            let response = http::Response::builder()
                .status(502)
                .header("Server", "angelcloud")
                .header("X-Powered-By", "internet")
                .header("X-Content-Type-Options", "nosniff")
                .header("Strict-Transport-Security", "max-age=15768000; preload")
                .header("Content-Type", "text/html; charset=utf-8")
                .body(())?;
            sender.send_response(response).await?;
            sender
                .send_data(Bytes::from_static(body.as_bytes()))
                .await?;
            sender.finish().await?;
            return Ok(());
        }
    };
    let mut out = http::Response::builder().status(response.status());
    for (name, value) in response.headers() {
        if !matches!(
            name.as_str(),
            "connection" | "transfer-encoding" | "keep-alive"
        ) {
            out = out.header(name, value);
        }
    }
    sender.send_response(out.body(())?).await?;
    let raw: http::Response<reqwest::Body> = response.into();
    let mut body = raw.into_body();
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        match frame.into_data() {
            Ok(data) => sender.send_data(data).await?,
            Err(frame) => {
                if let Ok(trailers) = frame.into_trailers() {
                    sender.send_trailers(trailers).await?;
                }
            }
        }
    }
    sender.finish().await?;
    Ok(())
}
