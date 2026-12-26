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
//!  "sid":"<portal session id>","op":"<operator id>","iat":<unix s>,"exp":<unix s>,
//!  "cap":["control","clipboard"],"ask":true,"pv":"<policy label>"}
//! ```
//!
//! `cap`, `ask` and `pv` are optional. `cap` names what the session may do
//! beyond seeing the screen; whatever it does not name is denied, and the
//! machine's own settings are not consulted. `ask` makes the agent wait for
//! whoever is at the machine to accept. `pv` is only logged.
//!
//! Enforcement is on when the build sets `RR_AUTH_PK` to the portal's public
//! key in standard base64. Without it this module does nothing.

use hbb_common::{
    base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine as _,
    },
    rendezvous_proto::control_permissions::Permission,
    sodiumoxide::crypto::sign,
};
use serde_json::{json, Value};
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

const MAX_POLICY_LEN: usize = 64;

const BUILD_KEY: Option<&str> = option_env!("RR_AUTH_PK");

/// The names the portal uses in `cap`.
const CAPABILITIES: [(&str, Permission); 12] = [
    ("control", Permission::keyboard),
    ("clipboard", Permission::clipboard),
    ("file", Permission::file),
    ("terminal", Permission::terminal),
    ("audio", Permission::audio),
    ("camera", Permission::camera),
    ("tunnel", Permission::tunnel),
    ("restart", Permission::restart),
    ("recording", Permission::recording),
    ("block_input", Permission::block_input),
    ("privacy_mode", Permission::privacy_mode),
    ("printer", Permission::remote_printer),
];
/// Have no name in `cap`: a managed session never gets them.
const NEVER_GRANTED: [Permission; 2] = [Permission::remote_modify, Permission::usb];
/// What the connection manager calls the permissions its user can switch.
const SWITCHES: [(&str, Permission); 8] = [
    ("keyboard", Permission::keyboard),
    ("clipboard", Permission::clipboard),
    ("audio", Permission::audio),
    ("file", Permission::file),
    ("restart", Permission::restart),
    ("recording", Permission::recording),
    ("block_input", Permission::block_input),
    ("privacy_mode", Permission::privacy_mode),
];
// `ControlPermissions.permissions` holds two bits per permission.
const DENY: u64 = 1;
const ALLOW: u64 = 2;

#[derive(Debug, Clone, PartialEq)]
pub struct Grant {
    pub jti: String,
    pub session: String,
    pub operator: String,
    pub exp: i64,
    /// The known names of `cap`, in the order of `CAPABILITIES`.
    pub capabilities: Vec<&'static str>,
    pub ask: bool,
    pub policy: String,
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

/// What this build understands, for the portal to read in the heartbeat. An
/// agent that does not say `cap` ignores it and opens the session with the
/// machine's own settings.
pub fn fill_heartbeat(body: &mut Value) {
    let managed = enforced() as u8;
    body["rr"] = json!({ "auth": managed, "cap": managed, "ask": managed, "usage": 1 });
}

fn shift(permission: Permission) -> u64 {
    permission as u64 * 2
}

/// The session's `ControlPermissions` with every permission decided, so the
/// machine's own settings are never consulted. `server` is what the rendezvous
/// server sent with the connection: it can deny, never allow.
pub fn permissions(capabilities: &[&str], server: Option<u64>) -> u64 {
    let server = server.unwrap_or_default();
    let named = CAPABILITIES.iter().fold(0, |bits, (name, permission)| {
        let denied_by_server = (server >> shift(*permission)) & 0b11 == DENY;
        let allowed = capabilities.contains(name) && !denied_by_server;
        bits | (if allowed { ALLOW } else { DENY }) << shift(*permission)
    });
    NEVER_GRANTED
        .iter()
        .fold(named, |bits, permission| bits | DENY << shift(*permission))
}

/// Whether the user at the machine may switch `name` on in the connection
/// manager during a session with these permissions. Switching off is always
/// allowed.
pub fn may_switch_on(permissions: Option<u64>, name: &str) -> bool {
    let Some(permissions) = permissions else {
        return false;
    };
    SWITCHES
        .iter()
        .any(|(switch, permission)| *switch == name && (permissions >> shift(*permission)) & 0b11 == ALLOW)
}

fn capabilities(cap: Option<&Value>) -> Result<Vec<&'static str>, Denied> {
    let Some(cap) = cap else {
        return Ok(Vec::new());
    };
    let listed = cap.as_array().ok_or(Denied::Malformed)?;
    Ok(CAPABILITIES
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| listed.iter().any(|x| x.as_str() == Some(name)))
        .collect())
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
    let v: Value = serde_json::from_slice(&payload).map_err(|_| Denied::Malformed)?;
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
    let ask = match v.get("ask") {
        None => false,
        Some(ask) => ask.as_bool().ok_or(Denied::Malformed)?,
    };
    Ok(Grant {
        jti,
        session: text("sid"),
        operator: text("op"),
        exp,
        capabilities: capabilities(v.get("cap"))?,
        ask,
        policy: text("pv").chars().take(MAX_POLICY_LEN).collect(),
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

    fn with(extra: Value) -> String {
        let mut v: Value = serde_json::from_str(&payload(DEVICE, "a", NOW, NOW + 60)).unwrap();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v.to_string()
    }

    fn state(permissions: u64, permission: Permission) -> u64 {
        (permissions >> shift(permission)) & 0b11
    }

    #[test]
    fn an_authorization_without_cap_only_shows_the_screen() {
        let (pk, sk) = sign::gen_keypair();
        let t = token(&sk, &payload(DEVICE, "a", NOW, NOW + 60));
        let grant = verify(&t, &pk, DEVICE, NOW).unwrap();
        assert!(grant.capabilities.is_empty());
        assert!(!grant.ask);
        let bits = permissions(&grant.capabilities, None);
        for (_, permission) in CAPABILITIES {
            assert_eq!(state(bits, permission), DENY, "{permission:?}");
        }
    }

    #[test]
    fn cap_allows_what_it_names_and_denies_the_rest() {
        let (pk, sk) = sign::gen_keypair();
        let t = token(
            &sk,
            &with(json!({"cap": ["clipboard", "control", "root", 7, "remote_modify", "usb"], "ask": true, "pv": "n2"})),
        );
        let grant = verify(&t, &pk, DEVICE, NOW).unwrap();
        assert_eq!(grant.capabilities, ["control", "clipboard"]);
        assert!(grant.ask);
        assert_eq!(grant.policy, "n2");
        let bits = permissions(&grant.capabilities, None);
        // keyboard is permission 0 and clipboard 2 in the protocol, two bits each.
        assert_eq!(bits & 0b11, ALLOW);
        assert_eq!((bits >> 4) & 0b11, ALLOW);
        for (name, permission) in CAPABILITIES {
            let expected = if name == "control" || name == "clipboard" { ALLOW } else { DENY };
            assert_eq!(state(bits, permission), expected, "{name}");
        }
    }

    #[test]
    fn every_name_maps_to_its_own_permission() {
        for (name, permission) in CAPABILITIES {
            let bits = permissions(&[name], None);
            assert_eq!(state(bits, permission), ALLOW, "{name}");
            assert_eq!(bits.count_ones(), 14, "{name}: one state per permission");
            assert_eq!((bits & 0xAAA_AAAA).count_ones(), 1, "{name}: only one allowed");
        }
    }

    #[test]
    fn remote_modify_and_usb_are_never_granted() {
        let all: Vec<&str> = CAPABILITIES.iter().map(|(name, _)| *name).collect();
        let bits = permissions(&all, Some(u64::MAX / 3 * 2));
        for permission in NEVER_GRANTED {
            assert_eq!(state(bits, permission), DENY, "{permission:?}");
        }
        assert_eq!(bits.count_ones(), 14);
    }

    #[test]
    fn the_rendezvous_server_can_deny_but_not_allow() {
        let server = DENY << shift(Permission::keyboard) | ALLOW << shift(Permission::file);
        let bits = permissions(&["control", "clipboard"], Some(server));
        assert_eq!(state(bits, Permission::keyboard), DENY);
        assert_eq!(state(bits, Permission::clipboard), ALLOW);
        assert_eq!(state(bits, Permission::file), DENY);
    }

    #[test]
    fn refuses_cap_or_ask_of_the_wrong_type() {
        let (pk, sk) = sign::gen_keypair();
        for extra in [json!({"cap": "control"}), json!({"cap": {"control": true}}), json!({"ask": "no"}), json!({"ask": 0})] {
            let t = token(&sk, &with(extra.clone()));
            assert_eq!(verify(&t, &pk, DEVICE, NOW), Err(Denied::Malformed), "{extra}");
        }
        let t = token(&sk, &with(json!({"cap": [], "ask": false, "pv": "x".repeat(200)})));
        let grant = verify(&t, &pk, DEVICE, NOW).unwrap();
        assert!(grant.capabilities.is_empty() && !grant.ask);
        assert_eq!(grant.policy.len(), MAX_POLICY_LEN);
    }

    #[test]
    fn the_user_at_the_machine_can_only_switch_on_what_was_granted() {
        let bits = Some(permissions(&["control", "file", "terminal"], None));
        assert!(may_switch_on(bits, "keyboard"));
        assert!(may_switch_on(bits, "file"));
        assert!(!may_switch_on(bits, "clipboard"));
        assert!(!may_switch_on(bits, "audio"));
        assert!(!may_switch_on(bits, "terminal"));
        assert!(!may_switch_on(None, "keyboard"));
    }

    #[test]
    fn the_heartbeat_says_what_this_build_understands() {
        let mut body = json!({});
        fill_heartbeat(&mut body);
        let managed = enforced() as u8;
        assert_eq!(body["rr"], json!({"auth": managed, "cap": managed, "ask": managed, "usage": 1}));
    }

    #[test]
    fn password_is_replaced_only_by_an_accepted_authorization_in_a_managed_build() {
        assert!(!replaces_password(false));
        assert_eq!(replaces_password(true), enforced());
    }
}
