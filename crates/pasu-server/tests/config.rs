//! What keeps a server from starting. Bundles are covered by `normalize`.

use pasu_server::config::Config;
use pasu_server::token::Token;

const BASE: &str = "database: db\napi_token_file: token\nconnectors: []\n";

fn load(text: &str) -> Result<Config, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.yaml");
    std::fs::write(&path, text).unwrap();
    Config::load(&path)
}

#[test]
fn paths_are_relative_to_the_file_and_the_default_is_loopback() {
    let config = load(BASE).unwrap();
    assert!(config.listen.ip().is_loopback());
    assert!(config.database.is_absolute() && config.database.ends_with("db"));
}

#[test]
fn an_open_address_needs_a_stated_proxy() {
    let open = format!("listen: 0.0.0.0:8787\n{BASE}");
    assert!(load(&open).unwrap_err().contains("TLS"));
    assert!(load(&format!("behind_tls_proxy: true\n{open}")).is_ok());
}

#[test]
fn an_unknown_key_is_refused() {
    assert!(load(&format!("lateness: 5\n{BASE}")).is_err());
}

#[test]
fn a_token_is_long_and_opens_only_with_its_own_text() {
    let secret = "0123456789abcdef0123456789abcdef";
    let token = Token::new(secret).unwrap();
    assert!(token.matches(secret));
    assert!(!token.matches(&secret[1..]));
    assert!(!token.matches(""));
    assert!(Token::new(&secret[1..]).is_err());
    assert!(Token::new(&secret.replace('0', " ")).is_err());
}

#[test]
fn an_address_for_alerts_is_checked_before_the_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("server.yaml");
    std::fs::write(
        dir.path().join("key"),
        "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw\n",
    )
    .unwrap();
    let alerts = |url: &str, key: &str| {
        let text = format!("alerts: {{url: '{url}', secret_file: {key}}}\n{BASE}");
        std::fs::write(&path, text).unwrap();
        Config::load(&path).unwrap().alerts()
    };
    assert!(alerts("https://notify.example/a", "key").unwrap().is_some());
    assert!(alerts("http://notify.example/a", "key").is_err());
    assert!(alerts("https://notify.example/a", "none").is_err());
    assert!(load(BASE).unwrap().alerts().unwrap().is_none());
}

#[test]
fn a_step_is_sent_again_for_a_quarter_of_an_hour_unless_stated() {
    let config = |extra: &str| {
        let actions = format!("{{url: 'https://a.example/', secret_file: key{extra}}}");
        load(&BASE.replace(
            "[]",
            &format!("[{{bundle: b, token_file: t, actions: {actions}}}]"),
        ))
    };
    let seconds = |extra: &str| {
        let actions = config(extra).unwrap().connectors.remove(0).actions;
        actions.unwrap().retry_for_seconds
    };
    assert_eq!(seconds(""), 900);
    assert_eq!(seconds(", retry_for_seconds: 0"), 0);
    assert!(config(", retry_for_seconds: 86401").is_err());
}
