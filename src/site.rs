//! The web site in a request: where the agent says the values go.

use url::Url;

pub struct Site {
    /// The URL as the agent sent it, with `https://` before a bare host name.
    pub url: String,
    /// Lower case, without a trailing dot.
    pub host: String,
    /// Scheme, host and port: what a new login saves as its website.
    pub origin: String,
}

impl Site {
    /// Reads a URL or a bare host name, which gets `https://`.
    pub fn parse(raw: &str) -> Option<Site> {
        let raw = raw.trim();
        let url = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
        let parsed = Url::parse(&url).ok()?;
        let host = normalize(parsed.host_str()?)?;
        Some(Site { origin: parsed.origin().ascii_serialization(), url, host })
    }

    /// True when a website saved in a vault item is this site or a parent domain of it.
    pub fn is_covered_by(&self, saved_uri: &str) -> bool {
        saved_host(saved_uri).is_some_and(|saved| {
            self.host == saved || self.host.strip_suffix(&saved).is_some_and(|rest| rest.ends_with('.'))
        })
    }
}

fn normalize(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

fn saved_host(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let parsed = if uri.contains("://") { Url::parse(uri) } else { Url::parse(&format!("https://{uri}")) };
    normalize(parsed.ok()?.host_str()?)
}

#[cfg(test)]
mod tests {
    use super::Site;

    fn covered(requested: &str, saved: &str) -> bool {
        Site::parse(requested).is_some_and(|site| site.is_covered_by(saved))
    }

    #[test]
    fn a_site_matches_its_own_host_and_parent_domains_only() {
        assert!(covered("https://github.com/login", "https://github.com"));
        assert!(covered("GitHub.com.", "github.com"));
        assert!(covered("https://gist.github.com", "https://github.com/session"));

        assert!(!covered("https://evilgithub.com", "https://github.com"));
        assert!(!covered("https://github.com.evil.example", "https://github.com"));
        assert!(!covered("https://github.com", "https://gist.github.com"));
        assert!(!covered("https://com", "https://github.com"));
    }

    #[test]
    fn a_site_needs_a_host() {
        assert_eq!(Site::parse("github.com/login").map(|site| site.url).as_deref(), Some("https://github.com/login"));
        assert_eq!(
            Site::parse("https://new.example:8443/a?b").map(|site| site.origin).as_deref(),
            Some("https://new.example:8443")
        );
        for bad in ["", "   ", "file:///etc/passwd", "https://"] {
            assert!(Site::parse(bad).is_none(), "{bad:?}");
        }
    }
}
