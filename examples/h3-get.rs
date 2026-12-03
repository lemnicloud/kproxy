// A small HTTP/3 smoke-test client. No certificate verification bypass.
use anyhow::{Context, Result};
use bytes::Buf;
use std::sync::Arc;
#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<_> = std::env::args().collect();
    // --kx <group> offers only that key exchange group, so success proves it was negotiated.
    let kx = match args.iter().position(|arg| arg == "--kx") {
        Some(i) => {
            anyhow::ensure!(i + 1 < args.len(), "--kx needs a group");
            let name = args.remove(i + 1);
            args.remove(i);
            Some(name)
        }
        None => None,
    };
    anyhow::ensure!(
        args.len() >= 5,
        "usage: h3-get <ip:port> <hostname> <path> <ca.pem> [cookie-value ...] [--body value] [--kx X25519MLKEM768|X25519]"
    );
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(kx) = kx {
        let group = match kx.as_str() {
            "X25519MLKEM768" => rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
            "X25519" => rustls::crypto::aws_lc_rs::kx_group::X25519,
            "secp256r1" => rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
            _ => anyhow::bail!("unsupported --kx group {kx}"),
        };
        provider.kx_groups = vec![group];
    }
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut std::fs::read(&args[4])?.as_slice()) {
        roots.add(c?)?;
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls)?,
    ));
    let destination: std::net::SocketAddr = args[1].parse()?;
    let bind = if destination.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let mut endpoint = quinn::Endpoint::client(bind.parse()?)?;
    endpoint.set_default_client_config(config);
    let conn = endpoint.connect(destination, &args[2])?.await?;
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move {
        let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let body_flag = args[5..]
        .iter()
        .position(|arg| arg == "--body")
        .map(|i| i + 5);
    let body = body_flag.and_then(|i| args.get(i + 1));
    anyhow::ensure!(
        body_flag.is_none() || body.is_some(),
        "--body needs a value"
    );
    let mut request = http::Request::builder().uri(format!("https://{}{}", args[2], args[3]));
    if let Some(body) = body {
        request = request.method("POST").header("content-length", body.len());
    }
    for cookie in &args[5..body_flag.unwrap_or(args.len())] {
        request = request.header(http::header::COOKIE, cookie);
    }
    let request = request.body(())?;
    let mut stream = client.send_request(request).await?;
    if let Some(body) = body {
        stream
            .send_data(bytes::Bytes::copy_from_slice(body.as_bytes()))
            .await?;
    }
    stream.finish().await?;
    let response = stream.recv_response().await?;
    anyhow::ensure!(
        response.status().is_success(),
        "HTTP/3 status {}",
        response.status()
    );
    let mut output = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.context("HTTP/3 response body")? {
        output.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    use std::io::Write;
    std::io::stdout().write_all(&output)?;
    drop(client);
    endpoint.close(0u32.into(), b"done");
    Ok(())
}
