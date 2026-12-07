//! Resolving an issuer's keys (browserid protocol v2 §3.2).

use browserid_core::IssuerKeys;

/// Is this the local development broker? No DNS record can exist for it, and
/// it can never be a production origin, so its support document is believed.
pub fn is_local(host: &str) -> bool {
    let host = host.split(':').next().unwrap_or(host);
    host == "localhost" || host.starts_with("127.")
}

/// The keys of `domain`, which must itself publish a `_browserid` record: a
/// domain with none is not an issuer, and the fallback broker's keys are
/// never returned in its place.
pub async fn resolve(broker_url: &str, domain: &str) -> Option<IssuerKeys> {
    if is_local(domain) {
        let broker = reqwest::Url::parse(broker_url).ok()?;
        let authority = match broker.port() {
            Some(p) => format!("{}:{p}", broker.host_str()?),
            None => broker.host_str()?.to_string(),
        };
        if authority != domain {
            return None;
        }
        let doc: browserid_core::discovery::SupportDocument = reqwest::Client::new()
            .get(format!("{}/.well-known/browserid", broker_url.trim_end_matches('/')))
            .timeout(std::time::Duration::from_secs(15))
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?
            .json()
            .await
            .ok()?;
        return IssuerKeys::new(doc.keys).ok();
    }
    let dns = browserid_dnssec::DnsFetcher::new().ok()?;
    let found = browserid_verifier::FallbackFetcher::with_dns_fetcher(dns, domain.to_string())
        .discover(domain)
        .await
        .ok()?;
    if !found.is_primary || found.authoritative_domain != domain {
        return None;
    }
    found.document.issuer_keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_names_are_local() {
        assert!(is_local("localhost:3000") && is_local("127.0.0.1"));
        assert!(!is_local("browserid.me") && !is_local("localhost.example"));
    }
}
