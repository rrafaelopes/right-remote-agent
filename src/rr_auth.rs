// Added by the Right Remote project on 2026-12-23.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! Per-session authorization issued by the Right Remote portal.
//!
//! A managed agent accepts a connection only when the rendezvous server hands
//! it an authorization signed by the portal, made out to this device and not
//! used before. The rendezvous server only carries it: it has no key to make
//! one. A connection that does not come through the rendezvous server (direct
//! IP access) carries none and is refused.
//!
//! Wire format, appended to `ControlledContext.conn_audit_ref` after `|`:
//!
//! ```text
//! rr1.<base64url, no padding, of an Ed25519 signed message>
//! ```
//!
//! The signed message is libsodium's combined form (signature followed by the
//! payload). The payload is JSON:
//!
//! ```text
//! {"typ":"rr-session","dev":"<this device's id>","jti":"<unique id>",
//!  "sid":"<portal session id>","op":"<operator id>","iat":<unix s>,"exp":<unix s>}
//! ```
//!
//! Enforcement is on when the build sets `RR_AUTH_PK` to the portal's public
//! key in standard base64. Without it this module does nothing.

use hbb_common::{
    base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    },
    sodiumoxide::crypto::sign,
};
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "rr1.";
const TOKEN_TYPE: &str = "rr-session";
/// Separates the audit reference from the authorization in `conn_audit_ref`.
pub const CONTEXT_SEPARATOR: char = '|';
const MAX_TOKEN_LEN: usize = 2048;
/// Tolerated difference between this machine's clock and the portal's.
const CLOCK_SKEW_SECS: i64 = 30;
/// An authorization only starts a session; the portal issues it for about a minute.
const MAX_LIFETIME_SECS: i64 = 300;
const MAX_REMEMBERED: usize = 10_000;

const BUILD_KEY: Option<&str> = option_env!("RR_AUTH_PK");

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub jti: String,
    pub session: String,
    pub operator: String,
    pub exp: i64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Denied {
    NoKey,
    Missing,
    Malformed,
    BadSignature,
    WrongDevice,
    NotYetValid,
    Expired,
    LifetimeTooLong,
    Replayed,
    CacheFull,
}

/// Whether this build requires an authorization for every incoming session.
pub fn enforced() -> bool {
    BUILD_KEY.map_or(false, |k| !k.trim().is_empty())
}

/// In a managed build the portal's authorization is what authenticates the
/// session: once it has been accepted, no password, click or device TOTP is
/// asked. A build without the key keeps RustDesk's own login.
pub fn replaces_password(authorized: bool) -> bool {
    authorized && enforced()
}

fn build_key() -> Option<sign::PublicKey> {
    let raw = STANDARD.decode(BUILD_KEY?.trim()).ok()?;
    sign::PublicKey::from_slice(&raw)
}

/// Splits `conn_audit_ref` into the audit reference and the authorization.
pub fn split_context(conn_audit_ref: &str) -> (&str, &str) {
    conn_audit_ref
        .split_once(CONTEXT_SEPARATOR)
        .unwrap_or((conn_audit_ref, ""))
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn verify(token: &str, key: &sign::PublicKey, device_id: &str, now: i64) -> Result<Grant, Denied> {
    if token.is_empty() {
        return Err(Denied::Missing);
    }
    if token.len() > MAX_TOKEN_LEN {
        return Err(Denied::Malformed);
    }
    let body = token.strip_prefix(PREFIX).ok_or(Denied::Malformed)?;
    let signed = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| Denied::Malformed)?;
    let payload = sign::verify(&signed, key).map_err(|_| Denied::BadSignature)?;
    let v: serde_json::Value = serde_json::from_slice(&payload).map_err(|_| Denied::Malformed)?;
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_owned();
    let number = |k: &str| v.get(k).and_then(|x| x.as_i64());

    if text("typ") != TOKEN_TYPE {
        return Err(Denied::Malformed);
    }
    let jti = text("jti");
    let (Some(iat), Some(exp)) = (number("iat"), number("exp")) else {
        return Err(Denied::Malformed);
    };
    if jti.is_empty() || jti.len() > 128 {
        return Err(Denied::Malformed);
    }
    if device_id.is_empty() || text("dev") != device_id {
        return Err(Denied::WrongDevice);
    }
    if exp <= iat || exp - iat > MAX_LIFETIME_SECS {
        return Err(Denied::LifetimeTooLong);
    }
    if now + CLOCK_SKEW_SECS < iat {
        return Err(Denied::NotYetValid);
    }
    if now > exp + CLOCK_SKEW_SECS {
        return Err(Denied::Expired);
    }
    Ok(Grant {
        jti,
        session: text("sid"),
        operator: text("op"),
        exp,
    })
}

/// Records `jti` as used. An authorization is remembered until it can no longer
/// pass `verify`, so a second use is refused for as long as it would be valid.
fn consume(used: &mut HashMap<String, i64>, jti: &str, exp: i64, now: i64) -> Result<(), Denied> {
    used.retain(|_, e| *e + CLOCK_SKEW_SECS >= now);
    if used.contains_key(jti) {
        return Err(Denied::Replayed);
    }
    if used.len() >= MAX_REMEMBERED {
        return Err(Denied::CacheFull);
    }
    used.insert(jti.to_owned(), exp);
    Ok(())
}

/// Checks and consumes the authorization carried in `conn_audit_ref`.
pub fn authorize(conn_audit_ref: &str, device_id: &str) -> Result<Grant, Denied> {
    static USED: OnceLock<Mutex<HashMap<String, i64>>> = OnceLock::new();
    let key = build_key().ok_or(Denied::NoKey)?;
    let (_, token) = split_context(conn_audit_ref);
    let now = now_secs();
    let grant = verify(token, &key, device_id, now)?;
    let mut used = USED
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| Denied::CacheFull)?;
    consume(&mut used, &grant.jti, grant.exp, now)?;
    Ok(grant)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE: &str = "123456789";
    const NOW: i64 = 1_800_000_000;

    fn token(sk: &sign::SecretKey, payload: &str) -> String {
        format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(sign::sign(payload.as_bytes(), sk))
        )
    }

    fn payload(dev: &str, jti: &str, iat: i64, exp: i64) -> String {
        serde_json::json!({
            "typ": TOKEN_TYPE, "dev": dev, "jti": jti, "sid": "s1", "op": "u1",
            "iat": iat, "exp": exp,
        })
        .to_string()
    }

    #[test]
    fn accepts_a_valid_authorization() {
        let (pk, sk) = sign::gen_keypair();
        let t = token(&sk, &payload(DEVICE, "a", NOW, NOW + 60));
        let grant = verify(&t, &pk, DEVICE, NOW + 5).unwrap();
        assert_eq!(grant.jti, "a");
        assert_eq!(grant.session, "s1");
        assert_eq!(grant.operator, "u1");
    }

    #[test]
    fn refuses_missing_and_malformed() {
        let (pk, sk) = sign::gen_keypair();
        assert_eq!(verify("", &pk, DEVICE, NOW), Err(Denied::Missing));
        assert_eq!(verify("cd1/punch", &pk, DEVICE, NOW), Err(Denied::Malformed));
        assert_eq!(verify("rr1.@@@", &pk, DEVICE, NOW), Err(Denied::Malformed));
        let not_ours = token(&sk, r#"{"typ":"other","dev":"123456789","jti":"a","iat":1,"exp":2}"#);
        assert_eq!(verify(&not_ours, &pk, DEVICE, NOW), Err(Denied::Malformed));
    }

    #[test]
    fn refuses_another_key_and_tampering() {
        let (pk, sk) = sign::gen_keypair();
        let (_, other_sk) = sign::gen_keypair();
        let forged = token(&other_sk, &payload(DEVICE, "a", NOW, NOW + 60));
        assert_eq!(verify(&forged, &pk, DEVICE, NOW), Err(Denied::BadSignature));

        let mut signed = sign::sign(payload(DEVICE, "a", NOW, NOW + 60).as_bytes(), &sk);
        let last = signed.len() - 1;
        signed[last] ^= 1;
        let tampered = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(signed));
        assert_eq!(verify(&tampered, &pk, DEVICE, NOW), Err(Denied::BadSignature));
    }

    #[test]
    fn refuses_another_device() {
        let (pk, sk) = sign::gen_keypair();
        let t = token(&sk, &payload("987654321", "a", NOW, NOW + 60));
        assert_eq!(verify(&t, &pk, DEVICE, NOW), Err(Denied::WrongDevice));
        let t = token(&sk, &payload("", "a", NOW, NOW + 60));
        assert_eq!(verify(&t, &pk, "", NOW), Err(Denied::WrongDevice));
    }

    #[test]
    fn refuses_outside_its_window() {
        let (pk, sk) = sign::gen_keypair();
        let t = token(&sk, &payload(DEVICE, "a", NOW, NOW + 60));
        assert_eq!(
            verify(&t, &pk, DEVICE, NOW + 60 + CLOCK_SKEW_SECS + 1),
            Err(Denied::Expired)
        );
        assert_eq!(
            verify(&t, &pk, DEVICE, NOW - CLOCK_SKEW_SECS - 1),
            Err(Denied::NotYetValid)
        );
        let long = token(&sk, &payload(DEVICE, "a", NOW, NOW + MAX_LIFETIME_SECS + 1));
        assert_eq!(verify(&long, &pk, DEVICE, NOW), Err(Denied::LifetimeTooLong));
    }

    #[test]
    fn an_authorization_is_used_once() {
        let mut used = HashMap::new();
        assert_eq!(consume(&mut used, "a", NOW + 60, NOW), Ok(()));
        assert_eq!(consume(&mut used, "a", NOW + 60, NOW + 1), Err(Denied::Replayed));
        assert_eq!(consume(&mut used, "b", NOW + 60, NOW + 1), Ok(()));
        // Forgotten only once it could no longer pass `verify`.
        assert_eq!(
            consume(&mut used, "a", NOW + 60, NOW + 60 + CLOCK_SKEW_SECS),
            Err(Denied::Replayed)
        );
        assert_eq!(
            consume(&mut used, "c", NOW + 200, NOW + 60 + CLOCK_SKEW_SECS + 1),
            Ok(())
        );
        assert!(!used.contains_key("a"));
    }

    #[test]
    fn splits_the_audit_reference_from_the_authorization() {
        assert_eq!(split_context("cd1/punch|rr1.abc"), ("cd1/punch", "rr1.abc"));
        assert_eq!(split_context("cd1/relay"), ("cd1/relay", ""));
        assert_eq!(split_context(""), ("", ""));
    }

    #[test]
    fn password_is_replaced_only_by_an_accepted_authorization_in_a_managed_build() {
        assert!(!replaces_password(false));
        assert_eq!(replaces_password(true), enforced());
    }
}
