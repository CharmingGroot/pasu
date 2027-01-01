//! Asks a connector to do something: one signed HTTP request per step, in the
//! form of Standard Webhooks.

use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::RETRY_AFTER;
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode, Url};
use sha2::Sha256;

use crate::event::Millis;

const CONNECT: Duration = Duration::from_secs(5);
const ANSWER: Duration = Duration::from_secs(20);
const PREFIX: &str = "whsec_";
const MIN_SECRET: usize = 24;

/// Where the actions of a connector go, and the key that signs them.
#[derive(Clone)]
pub struct Endpoint {
    url: Url,
    key: Vec<u8>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Endpoint({})", self.url)
    }
}

/// What is known after a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Done,
    /// Nothing was done, for now. The connector can say how long it will take.
    Later(Reason, Option<Millis>),
    Refused(Reason),
    /// The request was sent, but not whether it was carried out.
    Unknown(Reason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Unreachable,
    NoAnswer,
    Status(u16),
    /// The server stopped before the answer came.
    Interrupted,
    /// The configuration has no address for the action any more.
    NoAddress,
    /// The connector took nothing for so long that it was not asked.
    NotSent,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreachable => f.write_str("unreachable"),
            Self::NoAnswer => f.write_str("no_answer"),
            Self::Status(code) => write!(f, "status_{code}"),
            Self::Interrupted => f.write_str("interrupted"),
            Self::NoAddress => f.write_str("no_address"),
            Self::NotSent => f.write_str("not_sent"),
        }
    }
}

/// Reads an address that requests may go to.
pub fn address(url: &str) -> Result<Url, String> {
    let url: Url = url.parse().map_err(|_| "the address is not a URL")?;
    let local = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => return Err("the address has no host".to_owned()),
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && local) {
        return Err("the address must use https outside this host".to_owned());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the address must not have a password".to_owned());
    }
    Ok(url)
}

impl Endpoint {
    pub fn new(url: &str, secret: &str) -> Result<Self, String> {
        let url = address(url)?;
        let key = secret
            .strip_prefix(PREFIX)
            .and_then(|text| BASE64_STANDARD.decode(text).ok())
            .filter(|key| key.len() >= MIN_SECRET)
            .ok_or(format!(
                "a secret is `{PREFIX}` and the base64 of at least {MIN_SECRET} bytes"
            ))?;
        Ok(Self { url, key })
    }

    pub fn from_file(url: &str, secret: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(secret)
            .map_err(|error| format!("{}: {error}", secret.display()))?;
        Self::new(url, text.trim_end()).map_err(|error| format!("{}: {error}", secret.display()))
    }

    fn sign(&self, id: &str, seconds: i64, body: &str) -> Option<String> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).ok()?;
        mac.update(format!("{id}.{seconds}.{body}").as_bytes());
        let signature = BASE64_STANDARD.encode(mac.finalize().into_bytes());
        Some(format!("v1,{signature}"))
    }
}

/// Follows no redirect and uses no proxy: a request goes to the address in the
/// configuration or nowhere.
pub fn client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT)
        .timeout(ANSWER)
        .build()
}

/// `id` is the same whenever one step is sent again, so that the receiver can
/// leave out what it has done.
pub async fn send(
    client: &Client,
    endpoint: &Endpoint,
    id: &str,
    body: String,
    now: Millis,
) -> Answer {
    let seconds = now.div_euclid(1000);
    let Some(signature) = endpoint.sign(id, seconds, &body) else {
        return Answer::Refused(Reason::NoAddress);
    };
    let sent = client
        .post(endpoint.url.clone())
        .header("content-type", "application/json")
        .header("webhook-id", id)
        .header("webhook-timestamp", seconds)
        .header("webhook-signature", signature)
        .body(body)
        .send()
        .await;
    match sent {
        Ok(response) => {
            let asked = response.headers().get(RETRY_AFTER);
            let asked = asked.and_then(|value| pause(value.to_str().ok()?, now));
            judge(response.status(), asked)
        }
        Err(error) if error.is_connect() => Answer::Later(Reason::Unreachable, None),
        Err(_) => Answer::Unknown(Reason::NoAnswer),
    }
}

/// Reads `Retry-After`: seconds, or a date.
fn pause(text: &str, now: Millis) -> Option<Millis> {
    if let Ok(seconds) = text.parse::<u32>() {
        return Some(Millis::from(seconds) * 1000);
    }
    let at = httpdate::parse_http_date(text).ok()?;
    let at = at.duration_since(UNIX_EPOCH).ok()?.as_millis();
    Some(Millis::try_from(at).ok()?.saturating_sub(now).max(0))
}

fn judge(status: StatusCode, asked: Option<Millis>) -> Answer {
    let reason = Reason::Status(status.as_u16());
    match status {
        _ if status.is_success() => Answer::Done,
        StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
            Answer::Later(reason, asked)
        }
        // Something between here and the receiver gave up on it.
        StatusCode::BAD_GATEWAY | StatusCode::GATEWAY_TIMEOUT => Answer::Unknown(reason),
        _ => Answer::Refused(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    /// The example of the Standard Webhooks libraries.
    #[test]
    fn a_signature_is_the_one_that_receivers_expect() {
        let endpoint = Endpoint::new("https://example.com/hook", SECRET).unwrap();
        assert_eq!(
            endpoint.sign(
                "msg_p5jXN8AQM9LWM0D4loKWxJek",
                1_614_265_330,
                r#"{"test": 2432232314}"#
            ),
            Some("v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=".to_owned())
        );
    }

    #[test]
    fn an_action_leaves_this_host_encrypted_only() {
        for (url, good) in [
            ("https://example.com/hook", true),
            ("http://127.0.0.1:9000/hook", true),
            ("http://localhost/hook", true),
            ("http://example.com/hook", false),
            ("http://192.0.2.1/hook", false),
            ("https://name:word@example.com/", false),
            ("file:///etc/passwd", false),
            ("hook", false),
        ] {
            assert_eq!(Endpoint::new(url, SECRET).is_ok(), good, "{url}");
        }
        for secret in ["", "whsec_", "whsec_c2hvcnQ=", &SECRET[6..]] {
            assert!(Endpoint::new("https://example.com/", secret).is_err());
        }
    }

    #[test]
    fn a_receiver_can_say_when_it_is_back() {
        let now = 1_800_000_000_000;
        for (text, expected) in [
            ("120", Some(120_000)),
            ("0", Some(0)),
            ("Fri, 15 Jan 2027 08:01:00 GMT", Some(60_000)),
            ("Fri, 15 Jan 2027 07:00:00 GMT", Some(0)),
            ("-5", None),
            ("soon", None),
            ("", None),
        ] {
            assert_eq!(pause(text, now), expected, "{text}");
        }
    }

    #[test]
    fn only_an_answer_that_says_so_is_safe_to_repeat() {
        let judge = |code| judge(StatusCode::from_u16(code).unwrap(), Some(9));
        assert_eq!(judge(204), Answer::Done);
        assert_eq!(judge(503), Answer::Later(Reason::Status(503), Some(9)));
        assert_eq!(judge(504), Answer::Unknown(Reason::Status(504)));
        for code in [302, 400, 401, 404, 500] {
            assert_eq!(judge(code), Answer::Refused(Reason::Status(code)));
        }
    }
}
