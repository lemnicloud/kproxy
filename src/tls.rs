//! Shared TLS policy: post-quantum hybrid key exchange first, classical fallback.
use foreign_types::ForeignTypeRef;
use pingora::tls::ssl::SslRef;
use std::ffi::CStr;

/// OpenSSL groups for the TCP listener, in priority tiers separated by `/`.
/// A client that supports a hybrid group but only sent a classical key share is
/// asked to retry with the hybrid one. The tier syntax needs OpenSSL 3.5+, so
/// setting it fails on an older library or one without ML-KEM.
pub const GROUPS: &str = "X25519MLKEM768:SecP256r1MLKEM768 / X25519:secp256r1:secp384r1";

/// Install aws-lc-rs as rustls' process-wide provider. reqwest panics without
/// one; tonic uses it. Safe to call more than once.
pub fn install_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Name of the negotiated key exchange group, such as `X25519MLKEM768`.
pub fn negotiated_group(ssl: &SslRef) -> Option<String> {
    // SAFETY: the pointer is valid for the borrow; OpenSSL returns a static
    // string or null.
    let name = unsafe { openssl_sys::SSL_get0_group_name(ssl.as_ptr()) };
    if name.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora::tls::ssl::{SslAcceptor, SslMethod};

    #[test]
    fn openssl_accepts_post_quantum_groups() {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder.set_groups_list(GROUPS).unwrap();
    }

    #[test]
    fn rustls_prefers_post_quantum() {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            provider.kx_groups[0].name(),
            rustls::NamedGroup::X25519MLKEM768
        );
    }
}
