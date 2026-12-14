//! Bodyless forward authentication. Customer traffic stays in Pingora.
use anyhow::Result;
use pingora::http::RequestHeader;
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

pub struct Anubis {
    pub address: SocketAddr,
    pub pool: std::sync::Arc<crate::balance::Pool>,
    client: reqwest::Client,
}
impl Anubis {
    pub fn new(address: SocketAddr) -> Result<Self> {
        crate::tls::install_provider();
        Ok(Self {
            address,
            pool: std::sync::Arc::new(crate::balance::Pool::single(address)),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(3))
                .build()?,
        })
    }
    pub async fn check(
        &self,
        original: &RequestHeader,
        authority: &str,
        ip: IpAddr,
        tls: bool,
    ) -> Result<u16, reqwest::Error> {
        // Deliberate allowlist: no client X-Original-URI, forwarding headers,
        // request body, Content-Length or Transfer-Encoding reach the check.
        let mut req = self
            .client
            .get(format!(
                "http://{}/.within.website/x/cmd/anubis/api/check",
                self.address
            ))
            .header("Host", authority)
            .header("X-Real-IP", ip.to_string())
            .header("X-Forwarded-Method", original.method.as_str())
            .header(
                "X-Forwarded-Uri",
                original
                    .uri
                    .path_and_query()
                    .map(|v| v.as_str())
                    .unwrap_or("/"),
            )
            .header("X-Forwarded-Host", authority)
            .header("X-Forwarded-Proto", if tls { "https" } else { "http" });
        for name in ["cookie", "user-agent"] {
            for value in original.headers.get_all(name) {
                req = req.header(name, value.clone());
            }
        }
        Ok(req.send().await?.status().as_u16())
    }
}

pub fn challenge_location(uri: &http::Uri) -> String {
    let original = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    format!(
        "/.within.website/?redir={}",
        percent_encoding::utf8_percent_encode(original, percent_encoding::NON_ALPHANUMERIC)
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn redirect_encodes_path_and_query_as_one_value() {
        let uri = "/search?a=one&b=two%20words".parse().unwrap();
        let location = super::challenge_location(&uri);
        let parsed = url::Url::parse(&format!("https://customer.example{location}")).unwrap();
        let params = parsed.query_pairs().collect::<Vec<_>>();
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].0, "redir");
        assert_eq!(params[0].1, "/search?a=one&b=two%20words");
    }
}
