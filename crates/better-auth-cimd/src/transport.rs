use crate::{CimdError as Error, CimdOptions, Result};
use better_auth_utils::host::is_public_routable_host;
use http::{HeaderMap, Method};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    time::Duration,
};
use url::Url;

static LOOKUPS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);

/// Disable redirect handling and ambient proxies so only approved addresses are contacted.
pub fn no_redirect_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
}
pub fn validate_addresses(addresses: &[SocketAddr]) -> Result<()> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|a| !is_public_routable_host(&a.ip().to_string()))
    {
        return Err(Error::Transport(
            "metadata DNS answers must all be public-routable",
        ));
    }
    Ok(())
}
fn dns_error(e: std::io::Error) -> Error {
    use std::io::ErrorKind;
    let message = e.to_string().to_ascii_lowercase();
    if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
        || matches!(e.raw_os_error(), Some(11002 | -3))
        || [
            "eai_again",
            "temporary failure",
            "temporary error",
            "try again",
            "temporarily unavailable",
        ]
        .iter()
        .any(|s| message.contains(s))
    {
        Error::Transient("DNS temporarily unavailable")
    } else {
        Error::Transport("DNS lookup failed")
    }
}
async fn pinned(url: &Url, options: &CimdOptions) -> Result<reqwest::Client> {
    let host = url.host_str().ok_or(Error::Transport("missing host"))?;
    let allowed = options.allowed_hosts.iter().any(|s| s == host);
    if !allowed && !is_public_routable_host(host) {
        return Err(Error::Transport("reserved host"));
    }
    let mut client = no_redirect_client().timeout(options.timeout);
    if let Some(domain) = url.domain() {
        let permit = LOOKUPS.try_acquire().map_err(|_| Error::Capacity)?;
        let name = domain.to_owned();
        let port = url
            .port_or_known_default()
            .ok_or(Error::Transport("missing port"))?;
        // The OS resolver cannot be cancelled. Keep its permit inside the blocking job.
        let addresses = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (name, port)
                .to_socket_addrs()
                .map(|a| a.collect::<Vec<_>>())
        })
        .await
        .map_err(|_| Error::Transport("DNS worker failed"))?
        .map_err(dns_error)?;
        if !allowed || addresses.is_empty() {
            validate_addresses(&addresses)?
        }
        client = client.resolve_to_addrs(domain, &addresses);
    }
    client
        .build()
        .map_err(|_| Error::Transport("could not build HTTP client"))
}
fn network(e: reqwest::Error) -> Error {
    use std::{error::Error as _, io::ErrorKind::*};
    let mut source = e.source();
    while let Some(cause) = source {
        if let Some(io) = cause.downcast_ref::<std::io::Error>()
            && matches!(
                io.kind(),
                ConnectionRefused
                    | ConnectionReset
                    | TimedOut
                    | HostUnreachable
                    | NetworkUnreachable
                    | BrokenPipe
            )
        {
            return Error::Transient("metadata connection failed");
        }
        source = cause.source()
    }
    if e.is_timeout() {
        Error::Transient("metadata request timed out")
    } else {
        Error::Transport("metadata request failed")
    }
}

pub struct Resource {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}
fn json_content_type(value: &str) -> bool {
    let media = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media == "application/json" {
        return true;
    }
    media
        .strip_prefix("application/")
        .and_then(|s| s.strip_suffix("+json"))
        .is_some_and(|s| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}
pub async fn fetch_client_metadata_resource(
    url: &Url,
    method: Method,
    mut headers: HeaderMap,
    options: &CimdOptions,
    max_response_bytes: usize,
) -> Result<Resource> {
    if !matches!(method, Method::GET | Method::HEAD) {
        return Err(Error::Transport("only GET and HEAD supported"));
    }
    if url.scheme() != "https" && !options.local_test_url(url) {
        return Err(Error::Transport("HTTPS required"));
    }
    if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
        return Err(Error::Transport("invalid resource URL"));
    }
    headers.remove("host");
    let started = tokio::time::Instant::now();
    let client = tokio::time::timeout(options.timeout, pinned(url, options))
        .await
        .map_err(|_| Error::Transient("DNS timed out"))??;
    let remaining = options
        .timeout
        .checked_sub(started.elapsed())
        .unwrap_or(Duration::ZERO);
    tokio::time::timeout(remaining, async {
        let mut response = client
            .request(method.clone(), url.clone())
            .headers(headers)
            .send()
            .await
            .map_err(network)?;
        let status = response.status().as_u16();
        if status != 200 && status != 304 {
            return Err(Error::Http(status));
        }
        let headers = response.headers().clone();
        let mut body = vec![];
        if status == 200 && method == Method::GET {
            if !json_content_type(
                headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or(""),
            ) {
                return Err(Error::Invalid("metadata document must be JSON".into()));
            }
            if response
                .content_length()
                .is_some_and(|n| n > max_response_bytes as u64)
            {
                return Err(Error::TooLarge);
            }
            while let Some(chunk) = response.chunk().await.map_err(network)? {
                if chunk.len() > max_response_bytes - body.len() {
                    return Err(Error::TooLarge);
                }
                body.extend_from_slice(&chunk);
            }
        }
        Ok(Resource {
            status,
            headers,
            body,
        })
    })
    .await
    .map_err(|_| Error::Transient("metadata request timed out"))?
}

#[test]
fn temporary_resolver_errors_only() {
    use std::io::Error as Io;
    for e in [
        Io::from_raw_os_error(11002),
        Io::from_raw_os_error(-3),
        Io::other("getaddrinfo: EAI_AGAIN"),
        Io::other("Temporary failure in name resolution"),
    ] {
        assert!(dns_error(e).is_transient());
    }
    for e in [
        Io::from_raw_os_error(11001),
        Io::other("NXDOMAIN"),
        Io::other("Name or service not known"),
    ] {
        assert!(!dns_error(e).is_transient());
    }
}
