//! Requests to servers of clients.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::Duration;

use better_auth_cimd::{no_redirect_client, validate_addresses};
use better_auth_utils::host::{is_loopback_ip, is_public_routable_host};
use tokio::sync::Semaphore;
use url::Url;

use crate::types::{
    ClientMetadataResourceFetch, FetchFailure, FetchedResource, ResourceFetchRequest,
};

const TIMEOUT: Duration = Duration::from_secs(5);

/// Bounds the lookups, since the resolver of the system cannot be cancelled.
static LOOKUPS: Semaphore = Semaphore::const_new(16);

/// Sends requests over HTTPS to public servers. Every address of a host has
/// to be public, and the request goes to the addresses that were checked. Does
/// not use proxies or follow redirects, stops after five seconds, and refuses
/// oversized responses.
#[derive(Debug, Clone, Copy, Default)]
pub struct HttpFetch {
    allows_loopback: bool,
}

impl HttpFetch {
    /// Creates a sender that only reaches public servers.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allows_loopback: false,
        }
    }

    /// Also reaches `http` servers at a loopback IP address, such as
    /// `http://127.0.0.1:3000`. Only for tests.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_insecure_loopback_for_tests() -> Self {
        Self {
            allows_loopback: true,
        }
    }

    /// Creates a client that can only reach the checked addresses of the host.
    async fn pinned_client<L>(&self, url: &Url, lookup: L) -> Result<reqwest::Client, FetchFailure>
    where
        L: FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + 'static,
    {
        check_public_url(url, self.allows_loopback)
            .map_err(|message| FetchFailure::Refused(message.into()))?;
        let mut client = no_redirect_client().timeout(TIMEOUT);
        if let Some(domain) = url.domain() {
            let permit = LOOKUPS
                .try_acquire()
                .map_err(|_| FetchFailure::Capacity("too many DNS lookups".into()))?;
            let (name, port) = (domain.to_owned(), url.port_or_known_default());
            let addresses = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                lookup(&name, port.unwrap_or(443))
            })
            .await
            .map_err(|_| FetchFailure::Refused("DNS lookup failed".into()))?
            .map_err(|error| classify_lookup(&error))?;
            validate_addresses(&addresses).map_err(|_| {
                FetchFailure::Refused("the host does not resolve to public addresses only".into())
            })?;
            client = client.resolve_to_addrs(domain, &addresses);
        }
        client
            .build()
            .map_err(|_| FetchFailure::Refused("HTTP client is not available".into()))
    }
}

fn is_loopback_url(url: &Url) -> bool {
    url.scheme() == "http" && url.host_str().is_some_and(is_loopback_ip)
}

/// Checks a URL a client chose: `https`, no credentials, and a public host.
pub(crate) fn check_public_url(url: &Url, allows_loopback: bool) -> Result<(), &'static str> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the URL must not contain credentials");
    }
    if allows_loopback && is_loopback_url(url) {
        return Ok(());
    }
    if url.scheme() != "https" {
        return Err("the URL must use https");
    }
    if !url.host_str().is_some_and(is_public_routable_host) {
        return Err("the host must be public");
    }
    Ok(())
}

fn look_up(name: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((name, port).to_socket_addrs()?.collect())
}

fn classify_lookup(error: &io::Error) -> FetchFailure {
    // `WSATRY_AGAIN` and `EAI_AGAIN`.
    let is_temporary = matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ) || matches!(error.raw_os_error(), Some(11002 | -3))
        || {
            let message = error.to_string().to_ascii_lowercase();
            ["eai_again", "temporar", "try again"]
                .iter()
                .any(|part| message.contains(part))
        };
    if is_temporary {
        FetchFailure::Transient("DNS is temporarily unavailable".into())
    } else {
        FetchFailure::Refused("DNS lookup failed".into())
    }
}

fn is_transient(error: &reqwest::Error) -> bool {
    use std::io::ErrorKind;
    if error.is_timeout() {
        return true;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(error) = source {
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && matches!(
                error.kind(),
                ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::TimedOut
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::BrokenPipe
            )
        {
            return true;
        }
        source = error.source();
    }
    false
}

fn classify(error: &reqwest::Error) -> FetchFailure {
    if is_transient(error) {
        FetchFailure::Transient(error.to_string())
    } else {
        FetchFailure::Refused(error.to_string())
    }
}

async fn send(
    client: reqwest::Client,
    request: ResourceFetchRequest,
) -> Result<FetchedResource, FetchFailure> {
    let mut builder = client
        .request(request.method, request.url)
        .headers(request.headers);
    if let Some(body) = request.body {
        builder = builder.body(body);
    }
    let mut response = builder.send().await.map_err(|error| classify(&error))?;
    let limit = request.max_bytes;
    if limit == 0 {
        return Ok(FetchedResource {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: Vec::new(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(FetchFailure::TooLarge(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| classify(&error))? {
        if body.len() + chunk.len() > limit {
            return Err(FetchFailure::TooLarge(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(FetchedResource {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body,
    })
}

#[async_trait::async_trait]
impl ClientMetadataResourceFetch for HttpFetch {
    async fn fetch(
        &self,
        mut request: ResourceFetchRequest,
    ) -> Result<FetchedResource, FetchFailure> {
        // The host is the one that was checked.
        request.headers.remove(http::header::HOST);
        let exchange = async {
            let client = self.pinned_client(&request.url, look_up).await?;
            send(client, request).await
        };
        tokio::time::timeout(TIMEOUT, exchange)
            .await
            .unwrap_or_else(|_| Err(FetchFailure::Transient("request timed out".into())))
    }

    fn allows_insecure_loopback(&self) -> bool {
        self.allows_loopback
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    async fn resolved_to(
        fetch: HttpFetch,
        addresses: &'static [&'static str],
    ) -> Result<reqwest::Client, FetchFailure> {
        fetch
            .pinned_client(
                &url("https://rebind.example.com/keys"),
                move |name, port| {
                    assert_eq!((name, port), ("rebind.example.com", 443));
                    Ok(addresses
                        .iter()
                        .map(|address| SocketAddr::new(address.parse().unwrap(), port))
                        .collect())
                },
            )
            .await
    }

    #[tokio::test]
    async fn refuses_hosts_that_resolve_to_private_addresses() {
        for addresses in [
            &["127.0.0.1"][..],
            &["10.0.0.1"],
            &["169.254.169.254"],
            &["::1"],
            &["::ffff:127.0.0.1"],
            &["fd00::1"],
            &["8.8.8.8", "192.168.0.1"],
            &[],
        ] {
            // The loopback of tests is for addresses, not for names.
            for fetch in [
                HttpFetch::new(),
                HttpFetch::with_insecure_loopback_for_tests(),
            ] {
                let result = resolved_to(fetch, addresses).await;
                assert!(
                    matches!(result, Err(FetchFailure::Refused(_))),
                    "{addresses:?}"
                );
            }
        }
        assert!(resolved_to(HttpFetch::new(), &["8.8.8.8"]).await.is_ok());
    }

    #[test]
    fn checks_urls() {
        for refused in [
            "http://example.com/",
            "https://user@example.com/",
            "https://:secret@example.com/",
            "https://127.0.0.1/",
            "https://[::1]/",
            "https://169.254.169.254/latest/meta-data",
            "https://10.1.2.3/",
            "https://localhost/",
            "ftp://example.com/",
        ] {
            assert!(check_public_url(&url(refused), false).is_err(), "{refused}");
            assert!(check_public_url(&url(refused), true).is_err(), "{refused}");
        }
        assert!(check_public_url(&url("https://example.com/"), false).is_ok());
        let loopback = url("http://127.0.0.1:3000/");
        assert!(check_public_url(&loopback, false).is_err());
        assert!(check_public_url(&loopback, true).is_ok());
        assert!(check_public_url(&url("http://user@127.0.0.1/"), true).is_err());
        assert!(check_public_url(&url("http://10.0.0.1/"), true).is_err());
    }

    #[test]
    fn tells_temporary_lookup_errors_apart() {
        for error in [
            io::Error::from_raw_os_error(11002),
            io::Error::from_raw_os_error(-3),
            io::Error::other("Temporary failure in name resolution"),
        ] {
            assert!(matches!(
                classify_lookup(&error),
                FetchFailure::Transient(_)
            ));
        }
        let missing = io::Error::other("Name or service not known");
        assert!(matches!(
            classify_lookup(&missing),
            FetchFailure::Refused(_)
        ));
    }
}
