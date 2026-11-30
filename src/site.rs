//! The web site in a request: where the agent says the values go.

use rbw::api::UriMatchType;
use url::Url;

pub struct Site {
    /// The URL as the agent sent it, with `https://` before a bare host name.
    pub url: String,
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
        Some(Site {
            origin: parsed.origin().ascii_serialization(),
            scheme: parsed.scheme().to_owned(),
            url,
            host,
            parsed,
        })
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
                None | Some(UriMatchType::Domain) => {
                    self.host == saved_host
                        || self.host.strip_suffix(&saved_host).is_some_and(|rest| rest.ends_with('.'))
                }
                Some(UriMatchType::Host) => {
                    self.host == saved_host
                        && saved.port().is_none_or(|port| self.parsed.port_or_known_default() == Some(port))
                }
                Some(UriMatchType::Exact) => self.parsed.as_str() == saved.as_str(),
                Some(UriMatchType::StartsWith) => self.parsed.as_str().starts_with(saved.as_str()),
                Some(UriMatchType::RegularExpression | UriMatchType::Never) => false,
            }
    }
}

fn normalize(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn saved_url(uri: &str) -> Option<Url> {
    let uri = uri.trim();
    if uri.contains("://") { Url::parse(uri) } else { Url::parse(&format!("https://{uri}")) }.ok()
}
