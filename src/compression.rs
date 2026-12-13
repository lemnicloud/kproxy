use http::HeaderMap;

// Pingora currently ignores Accept-Encoding quality parameters. Negotiate here
// and give its streaming encoder a single acceptable representation.
pub fn choose(headers: &HeaderMap) -> Result<Option<&'static str>, ()> {
    // Keep fixed storage even when the client advertises many unknown codings.
    const CODINGS: [&str; 3] = ["zstd", "br", "gzip"];
    let mut qualities = [None; CODINGS.len()];
    let mut wildcard = None;
    let mut identity = None;
    for value in headers
        .get_all("accept-encoding")
        .iter()
        .filter_map(|h| h.to_str().ok())
    {
        for coding in value.split(',') {
            let mut parts = coding.split(';');
            let name = parts.next().unwrap_or("").trim();
            let slot = if name == "*" {
                &mut wildcard
            } else if name.eq_ignore_ascii_case("identity") {
                &mut identity
            } else if let Some(i) = CODINGS.iter().position(|c| name.eq_ignore_ascii_case(c)) {
                &mut qualities[i]
            } else {
                continue;
            };
            let mut quality = 1.0;
            for p in parts {
                if let Some((key, q)) = p.trim().split_once('=') {
                    if !key.trim().eq_ignore_ascii_case("q") {
                        continue;
                    }
                    quality = q
                        .trim()
                        .parse::<f32>()
                        .ok()
                        .filter(|q| q.is_finite() && *q >= 0.0 && *q <= 1.0)
                        .unwrap_or(0.0);
                }
            }
            *slot = Some(quality);
        }
    }
    let mut selected = None;
    let mut best = 0.0;
    for (name, quality) in CODINGS.into_iter().zip(qualities) {
        let q = quality.or(wildcard).unwrap_or(0.0);
        if q > best {
            best = q;
            selected = Some(name);
        }
    }
    if identity.is_some_and(|q| q > best) {
        return Ok(None);
    }
    if selected.is_none() && identity.or(wildcard) == Some(0.0) {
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
    fn repeated_headers() {
        let mut h = HeaderMap::new();
        h.append(
            "accept-encoding",
            "gzip, unknown, br;q=0.5".parse().unwrap(),
        );
        h.append("accept-encoding", "GZIP;Q=0, Zstd;Q=0".parse().unwrap());
        assert_eq!(choose(&h), Ok(Some("br")));
    }
    #[test]
    fn negotiation() {
        assert_eq!(accept("unknown"), Ok(None));
        assert_eq!(accept("*;q=0, identity;q=1"), Ok(None));
        assert_eq!(accept("identity;q=0, unknown"), Err(()));
        assert_eq!(accept("gzip, br, zstd"), Ok(Some("zstd")));
        assert_eq!(accept("br;q=1,zstd;q=0,gzip;q=0.5"), Ok(Some("br")));
        assert_eq!(accept("zstd;q=0,br;q=0,gzip;q=0"), Ok(None));
        assert_eq!(accept("*;q=0"), Err(()));
        assert_eq!(accept("*;q=1,zstd;q=0"), Ok(Some("br")));
        assert_eq!(accept("gzip;q=0.3,identity;q=0.9"), Ok(None));
        assert_eq!(accept("zstd;q=NaN, gzip"), Ok(Some("gzip")));
    }
}
