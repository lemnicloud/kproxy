use crate::{
    Options,
    proto::{
        AcmeChallengeRequest, CertificatesRequest, ReportRequest, WatchRequest,
        edge_client::EdgeClient,
    },
    state::State,
};
use anyhow::{Context, Result, bail};
use std::{sync::Arc, time::Duration};
use tonic::{
    Request,
    transport::{Certificate, ClientTlsConfig, Endpoint},
};

#[derive(Clone)]
pub struct ChallengeClient {
    client: EdgeClient<tonic::transport::Channel>,
    edge_id: String,
    token: tonic::metadata::MetadataValue<tonic::metadata::Ascii>,
}
pub async fn challenge(
    state: &State,
    hostname: &str,
    token: &str,
) -> std::result::Result<String, tonic::Status> {
    let mut connection = state
        .challenge_client
        .read()
        .unwrap()
        .clone()
        .ok_or_else(|| tonic::Status::unavailable("backend connection unavailable"))?;
    let mut request = Request::new(AcmeChallengeRequest {
        edge_id: connection.edge_id,
        hostname: hostname.to_string(),
        token: token.to_string(),
    });
    request
        .metadata_mut()
        .insert("authorization", connection.token);
    request.set_timeout(Duration::from_secs(3));
    let response = tokio::time::timeout(
        Duration::from_secs(3),
        connection.client.get_acme_challenge(request),
    )
    .await
    .map_err(|_| tonic::Status::deadline_exceeded("challenge lookup timed out"))??;
    Ok(response.into_inner().key_authorization)
}

struct Backoff(u64);
impl Backoff {
    fn reset(&mut self) {
        self.0 = 1
    }
    fn next(&mut self, jitter: u8) -> Duration {
        let millis = self.0 * 1000;
        self.0 = (self.0 * 2).min(30);
        // Spread reconnects over the last quarter of each interval.
        Duration::from_millis(millis - millis * u64::from(jitter) / 1020)
    }
}

pub async fn run(
    state: Arc<State>,
    options: Options,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let mut backoff = Backoff(1);
    loop {
        let result = tokio::select! {_ = stop.changed()=>return, result=watch(state.clone(),&options,&mut backoff)=>result};
        state
            .metrics
            .connected
            .store(false, std::sync::atomic::Ordering::Relaxed);
        if let Err(err) = result {
            eprintln!("kproxy control connection unavailable: {err}");
        }
        let mut jitter = [0u8];
        let _ = openssl::rand::rand_bytes(&mut jitter);
        tokio::select! {_ = stop.changed()=>return,_=tokio::time::sleep(backoff.next(jitter[0]))=>{}}
    }
}
fn control_endpoint(options: &Options) -> Result<Endpoint> {
    let address = if options.backend.contains("://") {
        options.backend.clone()
    } else {
        format!("http://{}", options.backend)
    };
    let uri: http::Uri = address.parse()?;
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        bail!("control connection must use HTTP or HTTPS")
    }
    let mut endpoint = Endpoint::from_shared(address)?
        .connect_timeout(Duration::from_secs(10))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .keep_alive_timeout(Duration::from_secs(10));
    if uri.scheme_str() == Some("https") {
        let mut tls = ClientTlsConfig::new().with_native_roots();
        if let Some(path) = &options.ca_file {
            tls = tls.ca_certificate(Certificate::from_pem(std::fs::read(path)?));
        }
        endpoint = endpoint.tls_config(tls)?;
    }
    Ok(endpoint)
}
async fn watch(state: Arc<State>, options: &Options, backoff: &mut Backoff) -> Result<()> {
    let channel = control_endpoint(options)?.connect().await?;
    let token: tonic::metadata::MetadataValue<_> = format!("Bearer {}", options.token)
        .parse()
        .context("invalid edge credential")?;
    let mut client = EdgeClient::new(channel).max_decoding_message_size(32 * 1024 * 1024);
    *state.challenge_client.write().unwrap() = Some(ChallengeClient {
        client: client.clone(),
        edge_id: options.edge_id.clone(),
        token: token.clone(),
    });
    let mut req = Request::new(WatchRequest {
        edge_id: options.edge_id.clone(),
        // Protocol 2: certificates arrive as hashes and are fetched once, below.
        protocol_version: 2,
        traffic_capabilities: state.traffic_capabilities(),
    });
    req.metadata_mut().insert("authorization", token.clone());
    let mut stream = client.watch(req).await?.into_inner();
    state
        .metrics
        .connected
        .store(true, std::sync::atomic::Ordering::Relaxed);
    loop {
        let snapshot = tokio::time::timeout(Duration::from_secs(90), stream.message())
            .await
            .context("control stream stalled")??
            .context("control stream closed")?;
        let revision = snapshot.revision.clone();
        // Fetch only the certificates this edge doesn't hold. One that can't be fetched is
        // skipped by apply, and fetched again with the next snapshot.
        for chunk in state.missing_certificates(&snapshot).chunks(64) {
            let mut request = Request::new(CertificatesRequest {
                edge_id: options.edge_id.clone(),
                sha256: chunk.to_vec(),
            });
            request
                .metadata_mut()
                .insert("authorization", token.clone());
            request.set_timeout(Duration::from_secs(10));
            match client.get_certificates(request).await {
                Ok(response) => state.store_certificates(response.into_inner().certificates),
                Err(err) => eprintln!("kproxy could not fetch certificates: {err}"),
            }
        }
        let result = state.apply(snapshot);
        let rejected = result.is_err();
        if rejected {
            eprintln!("kproxy rejected configuration");
        } else {
            backoff.reset();
            state
                .metrics
                .last_snapshot
                .store(Some(Arc::new(std::time::Instant::now())));
        }
        let skipped = result.unwrap_or_default();
        if !skipped.is_empty() {
            eprintln!("kproxy skipped certificates for {}", skipped.join(", "));
        }
        let mut report = Request::new(ReportRequest {
            edge_id: options.edge_id.clone(),
            revision,
            error: if rejected {
                "invalid snapshot".into()
            } else {
                String::new()
            },
            skipped_certificates: skipped,
        });
        report.metadata_mut().insert("authorization", token.clone());
        let _ = tokio::time::timeout(Duration::from_secs(10), client.report(report)).await;
    }
}

pub fn edge_id(state: &State) -> Option<String> {
    state
        .challenge_client
        .read()
        .unwrap()
        .as_ref()
        .map(|c| c.edge_id.clone())
}
pub async fn list_buckets(
    state: &State,
    request: &crate::storage_proto::SignedRequest,
) -> Result<crate::proto::StorageListResponse> {
    let mut connection = state
        .challenge_client
        .read()
        .unwrap()
        .clone()
        .context("backend unavailable")?;
    let mut req = Request::new(crate::proto::StorageListRequest {
        edge_id: connection.edge_id,
        method: request.method.clone(),
        authority: request.authority.clone(),
        escaped_path: request.escaped_path.clone(),
        raw_query: request.raw_query.clone(),
        headers: request
            .headers
            .iter()
            .map(|h| crate::proto::StorageListHeader {
                name: h.name.clone(),
                values: h.values.clone(),
            })
            .collect(),
    });
    req.metadata_mut().insert("authorization", connection.token);
    req.set_timeout(Duration::from_secs(3));
    Ok(connection
        .client
        .list_storage_buckets(req)
        .await?
        .into_inner())
}

impl ChallengeClient {
    fn request<T>(&self, body: T) -> Request<T> {
        let mut req = Request::new(body);
        req.metadata_mut()
            .insert("authorization", self.token.clone());
        req.set_timeout(Duration::from_secs(5));
        req
    }
}

pub async fn wake(state: &State, id: &str) -> Result<crate::proto::WakeResponse> {
    let mut c = state
        .challenge_client
        .read()
        .unwrap()
        .clone()
        .context("backend unavailable")?;
    let req = c.request(crate::proto::WakeRequest {
        edge_id: c.edge_id.clone(),
        service_id: id.to_owned(),
    });
    Ok(c.client.wake(req).await?.into_inner())
}

pub async fn report_idle(state: &State, id: &str, allocation: &str) -> Result<bool> {
    let mut c = state
        .challenge_client
        .read()
        .unwrap()
        .clone()
        .context("backend unavailable")?;
    let req = c.request(crate::proto::IdleRequest {
        edge_id: c.edge_id.clone(),
        service_id: id.to_owned(),
        allocation: allocation.to_owned(),
    });
    Ok(c.client.report_idle(req).await?.into_inner().status == "accepted")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn reconnect_delay_caps_and_resets() {
        let mut b = super::Backoff(1);
        for expected in [1, 2, 4, 8, 16, 30, 30] {
            assert_eq!(b.next(0), std::time::Duration::from_secs(expected))
        }
        b.reset();
        assert_eq!(b.next(255), std::time::Duration::from_millis(750));
    }
    #[test]
    fn explicit_plaintext_and_tls_endpoints() {
        for (url, accepted) in [
            ("10.0.0.10:7443", true),
            ("backend.internal:7443", true),
            ("http://10.0.0.10:7443", true),
            ("http://backend.internal:7443", true),
            ("http://[fd67::1]:7443", true),
            ("https://backend.internal:7443", true),
            ("ftp://backend.internal:7443", false),
        ] {
            let options = Options::try_parse_from([
                "kproxy",
                "--backend",
                url,
                "--edge-id",
                "edge",
                "--token",
                "test-token",
            ])
            .unwrap();
            assert_eq!(control_endpoint(&options).is_ok(), accepted, "{url}");
        }
    }

    #[test]
    fn default_backend_uses_plaintext() {
        let options =
            Options::try_parse_from(["kproxy", "--edge-id", "edge", "--token", "test-token"])
                .unwrap();
        assert_eq!(options.backend, "http://127.0.0.1:7443");
        assert_eq!(
            control_endpoint(&options).unwrap().uri().scheme_str(),
            Some("http")
        );
    }
}
