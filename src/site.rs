//! The web site in a request: where the agent says the values go.

use rbw::api::UriMatchType;
use url::Url;

pub struct Site {
    /// `http` or `https`.
    pub scheme: String,
    /// Lower case, without a trailing dot.
    pub host: String,
    /// Scheme, host and port: what a new login saves as its website.
    pub origin: String,
    parsed: Url,
}

impl Site {
    /// Reads a URL or a bare host name, which gets `https://`. Only web pages: `http` and
    /// `https`.
    pub fn parse(raw: &str) -> Option<Site> {
        let raw = raw.trim();
        let url = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
        let parsed = Url::parse(&url).ok()?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return None;
        }
        let host = normalize(parsed.host_str()?)?;
        Some(Site { origin: parsed.origin().ascii_serialization(), scheme: parsed.scheme().to_owned(), host, parsed })
    }

    pub fn is_encrypted(&self) -> bool {
        self.scheme == "https"
    }

    /// The site as an approval names it: the scheme and the host.
    pub fn target(&self) -> String {
        format!("{}://{}", self.scheme, self.host)
    }

    /// True when a website saved in a vault item covers this site. A saved `https` website, or
    /// one without a scheme, covers only `https` pages. A saved `http` website covers both.
    /// Other schemes (`androidapp://`, `iosapp://`) are not web sites. The match type makes the
    /// match narrower: `Host` needs the same host (and port, when the saved website has one),
    /// `Exact` the same URL, and `StartsWith` a URL that starts with the saved one. A regular
    /// expression matches nothing. `Domain`, or no type, needs the same host or a parent domain.
    pub fn is_covered_by(&self, saved_uri: &str, match_type: Option<UriMatchType>) -> bool {
        let Some(saved) = saved_url(saved_uri) else {
            return false;
        };
        let scheme_covers = match saved.scheme() {
            "https" => self.is_encrypted(),
            "http" => true,
            _ => false,
        };
        let Some(saved_host) = saved.host_str().and_then(normalize) else {
            return false;
        };
        scheme_covers
            && match match_type {
                None | Some(UriMatchType::Domain) => domain_covers(&self.host, &saved, &saved_host),
                Some(UriMatchType::Host) => {
                    self.host == saved_host
                        && named_port(saved_uri).is_none_or(|port| self.parsed.port_or_known_default() == Some(port))
                }
                Some(UriMatchType::Exact) => self.parsed.as_str() == saved.as_str(),
                Some(UriMatchType::StartsWith) => self.parsed.as_str().starts_with(saved.as_str()),
                Some(UriMatchType::RegularExpression | UriMatchType::Never) => false,
            }
    }
}

/// A Domain match is a suffix match on labels, but `localhost`, an IP address and a host of one
/// label have no parent domain on another machine: each `*.localhost` name is the local machine.
fn domain_covers(page_host: &str, saved: &Url, saved_host: &str) -> bool {
    if page_host == saved_host {
        return true;
    }
    let parent_is_another_host = !matches!(saved.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_)))
        && saved_host != "localhost"
        && saved_host.contains('.');
    parent_is_another_host && page_host.strip_suffix(saved_host).is_some_and(|rest| rest.ends_with('.'))
}

/// The port that the saved text names, also when it is the default port of its scheme. The parsed
/// URL drops a default port, so the text is the only place that names it.
fn named_port(uri: &str) -> Option<u16> {
    let uri = uri.trim();
    let authority = match uri.split_once("://") {
        Some((scheme, rest)) if !scheme.contains(['/', '?', '#']) => rest,
        _ => uri,
    };
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let after_host = host.rsplit_once(']').map_or(host, |(_, rest)| rest);
    after_host.rsplit_once(':')?.1.parse().ok()
}

fn normalize(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn saved_url(uri: &str) -> Option<Url> {
    let uri = uri.trim();
    if uri.contains("://") { Url::parse(uri) } else { Url::parse(&format!("https://{uri}")) }.ok()
}
