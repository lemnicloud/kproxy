use http::HeaderMap;

// Pingora currently ignores Accept-Encoding quality parameters. Negotiate here
// and give its streaming encoder a single acceptable representation.
pub fn choose(headers: &HeaderMap) -> Result<Option<&'static str>, ()> {
    let mut qualities = std::collections::HashMap::<String, f32>::new();
    for value in headers
        .get_all("accept-encoding")
        .iter()
        .filter_map(|h| h.to_str().ok())
    {
        for coding in value.split(',') {
            let mut parts = coding.split(';');
            let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            let mut quality = 1.0;
            for p in parts {
                if let Some(q) = p.trim().strip_prefix("q=") {
                    quality = q
                        .parse::<f32>()
                        .ok()
                        .filter(|q| q.is_finite() && *q >= 0.0 && *q <= 1.0)
                        .unwrap_or(0.0);
                }
            }
            qualities.insert(name, quality);
        }
    }
    if qualities.is_empty() {
        return Ok(None);
    }
    let wildcard = qualities.get("*").copied().unwrap_or(0.0);
    let mut selected = None;
    let mut best = 0.0;
    for name in ["zstd", "br", "gzip"] {
        let q = qualities.get(name).copied().unwrap_or(wildcard);
        if q > best {
            best = q;
            selected = Some(name);
        }
    }
    let identity = qualities.get("identity").copied().unwrap_or(
        if wildcard == 0.0 && qualities.contains_key("*") {
            0.0
        } else {
            1.0
        },
    );
    if qualities.contains_key("identity") && identity > best {
        return Ok(None);
    }
    if selected.is_none() && identity == 0.0 {
        return Err(());
    }
    Ok(selected)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn accept(s: &str) -> Result<Option<&'static str>, ()> {
        let mut h = HeaderMap::new();
        h.insert("accept-encoding", s.parse().unwrap());
        choose(&h)
    }
    #[test]
    fn negotiation() {
        assert_eq!(accept("gzip, br, zstd"), Ok(Some("zstd")));
        assert_eq!(accept("br;q=1,zstd;q=0,gzip;q=0.5"), Ok(Some("br")));
        assert_eq!(accept("zstd;q=0,br;q=0,gzip;q=0"), Ok(None));
        assert_eq!(accept("*;q=0"), Err(()));
        assert_eq!(accept("*;q=1,zstd;q=0"), Ok(Some("br")));
        assert_eq!(accept("gzip;q=0.3,identity;q=0.9"), Ok(None));
        assert_eq!(accept("zstd;q=NaN, gzip"), Ok(Some("gzip")));
    }
}
