// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! "Open in the application": how the technician's application starts a
//! session from the portal. The contract with the portal is in
//! `briefs/CONTRATO-app-tecnico.md`.
//!
//! The link carries a single-use pickup code, never the authorization: the
//! operating system passes a link on the command line, where other programs
//! can read it. The application exchanges the code with the portal for the
//! device id and the token (ticket plus `rr1` authorization) and keeps the
//! token in memory only, to send it where the web client sends its own.

use hbb_common::{config::Config, log};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Mutex};

const LINK_HOST: &str = "abrir";
const REDEEM_PATH: &str = "/api/rr/app-session";
const MAX_TOKEN_LEN: usize = 4096;

lazy_static::lazy_static! {
    static ref TOKENS: Mutex<HashMap<String, String>> = Default::default();
}

fn is_word(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The pickup code of `<prefix>abrir?c=<code>`; `None` for any other link.
fn code_from_link<'a>(link: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = link.strip_prefix(prefix)?.strip_prefix(LINK_HOST)?;
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    let code = rest.strip_prefix("?c=")?;
    is_word(code, 32, 128).then_some(code)
}

/// The device id and token of the portal's answer, or the message to show.
fn session_from_response(body: &str) -> Result<(String, String), String> {
    let invalid = || "O portal devolveu uma resposta inválida.".to_owned();
    let v: Value = serde_json::from_str(body).map_err(|_| invalid())?;
    if let Some(error) = v["error"].as_str() {
        let error: String = error.chars().filter(|c| !c.is_control()).take(200).collect();
        return Err(error);
    }
    let id = v["id"].as_str().unwrap_or_default();
    let token = v["token"].as_str().unwrap_or_default();
    let token_ok = !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token.bytes().all(|b| b.is_ascii_graphic());
    if !is_word(id, 6, 32) || !token_ok {
        return Err(invalid());
    }
    Ok((id.to_owned(), token.to_owned()))
}

fn redeem(link: &str) -> Result<String, String> {
    let code = code_from_link(link, &crate::get_uri_prefix())
        .ok_or("Este link não é um atendimento do portal.")?;
    let api = crate::common::get_api_server(
        Config::get_option("api-server"),
        Config::get_option("custom-rendezvous-server"),
    );
    if api.is_empty() {
        return Err("Este aplicativo não tem o endereço do portal.".to_owned());
    }
    let body = json!({ "code": code }).to_string();
    let response = crate::common::post_request_sync(format!("{api}{REDEEM_PATH}"), body, "")
        .map_err(|err| {
            log::warn!("Right Remote: pickup failed: {err}");
            "Não foi possível falar com o portal.".to_owned()
        })?;
    let (id, token) = session_from_response(&response)?;
    TOKENS.lock().unwrap().insert(id.clone(), token);
    Ok(id)
}

/// Exchanges a link for a session. Returns JSON for the interface:
/// `{"id": ...}` to open, or `{"error": ...}` to show.
pub fn open(link: &str) -> String {
    match redeem(link) {
        Ok(id) => json!({ "id": id }),
        Err(error) => json!({ "error": error }),
    }
    .to_string()
}

/// The token a session to `id` sends to the rendezvous server, if the portal
/// opened it.
pub fn token_for(id: &str) -> Option<String> {
    TOKENS.lock().unwrap().get(id).cloned()
}

/// The technician's application connects only where the portal sent it.
pub fn may_start(peer: &str) -> bool {
    !crate::rr_brand::is_technician() || token_for(peer).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "rightremotetecnico://";
    const CODE: &str = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4";

    #[test]
    fn only_a_pickup_link_yields_a_code() {
        let link = |rest: &str| format!("{PREFIX}{rest}");
        assert_eq!(code_from_link(&link(&format!("abrir?c={CODE}")), PREFIX), Some(CODE));
        assert_eq!(code_from_link(&link(&format!("abrir/?c={CODE}")), PREFIX), Some(CODE));
        assert_eq!(code_from_link(&link("abrir?c=short"), PREFIX), None);
        assert_eq!(code_from_link(&link(&format!("abrir?c={CODE}&id=1")), PREFIX), None);
        assert_eq!(code_from_link(&link("connect/123456789"), PREFIX), None);
        assert_eq!(code_from_link(&link("123456789?password=x"), PREFIX), None);
        assert_eq!(code_from_link(&format!("rustdesk://abrir?c={CODE}"), PREFIX), None);
    }

    #[test]
    fn reads_the_session_or_the_portal_error() {
        assert_eq!(
            session_from_response(r#"{"id":"714277150","token":"tk|rr1.abc","name":"PC"}"#),
            Ok(("714277150".to_owned(), "tk|rr1.abc".to_owned()))
        );
        assert_eq!(
            session_from_response(r#"{"error":"Este link já foi usado."}"#),
            Err("Este link já foi usado.".to_owned())
        );
        for bad in [
            "",
            "not json",
            r#"{"id":"714277150"}"#,
            r#"{"id":"1; rm","token":"t"}"#,
            r#"{"id":"714277150","token":"a b"}"#,
        ] {
            assert!(session_from_response(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_session_has_a_token_only_after_the_portal_opened_it() {
        assert_eq!(token_for("600000001"), None);
        TOKENS
            .lock()
            .unwrap()
            .insert("600000001".to_owned(), "tk|rr1.abc".to_owned());
        assert_eq!(token_for("600000001").as_deref(), Some("tk|rr1.abc"));
        assert_eq!(token_for("600000002"), None);
    }
}
