// Added by the Right Remote project on 2026-12-25.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! Automatic update of the managed agent, from the Right Remote portal.
//!
//! The portal announces a version in the heartbeat answer, only to the
//! devices it was released for:
//!
//! ```text
//! "rr_update": {"version": "11", "ticket": "<opaque, issued by the portal>"}
//! ```
//!
//! The agent then fetches `GET <api>/api/rr/update/manifest?t=<ticket>`:
//!
//! ```text
//! {"manifest": "<base64 of the manifest bytes>", "sig": "<base64, 64 bytes>"}
//! ```
//!
//! `sig` is an Ed25519 detached signature over `"RightRemote update v1\n"`
//! followed by the manifest bytes. The manifest is JSON:
//!
//! ```text
//! {"v":1,"app":"RightRemote","flavor":"cliente","platform":"windows",
//!  "arch":"x86_64","version":"11","file":"RightRemote-install.exe",
//!  "size":<bytes>,"sha256":"<64 hex>","date":"2026-12-25"}
//! ```
//!
//! The portal stores and hands out; it cannot make a version. Trust comes
//! from the signature, checked against the publishing key the build embeds in
//! `RR_UPDATE_PK` (standard base64; a second, spare key may follow a comma).
//! That key pair is not the one that signs session authorizations, and its
//! private half is kept off the server (`tools/rr_sign_update.py`). Without
//! `RR_UPDATE_PK`, or without `RR_VERSION`, this module does nothing.
//!
//! A manifest for another flavor, or for a version that is not greater than
//! the one running, is refused: this channel never goes back a version. The
//! package comes from `GET <api>/api/rr/update/file?t=<ticket>` and has to
//! match the manifest's size and SHA-256. Installing reuses RustDesk's own
//! path (`updater.rs`: verified copy, then `--update` started by the
//! service), and only happens with no session open. RustDesk's update check
//! stays off (`rr_brand::UPDATE_CHECK`).
//!
//! The outcome goes back in the heartbeat body as `rr_update`:
//! `{"version","status":"installing"|"installed"|"failed","error":"<code>"}`.

use crate::rr_version::{self, Number};
use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    config::Status,
    sodiumoxide::crypto::sign,
};
use serde_json::{json, Value};

const BUILD_KEYS: Option<&str> = option_env!("RR_UPDATE_PK");
const SIGNATURE_CONTEXT: &[u8] = b"RightRemote update v1\n";
const MANIFEST_VERSION: u64 = 1;
const PLATFORM: &str = "windows";
const MAX_ENVELOPE_BYTES: u64 = 64 * 1024;
const MAX_PACKAGE_BYTES: u64 = 300 * 1024 * 1024;
/// The installer kills the agent's windows each time it runs, so a version
/// that does not take is not tried forever.
const MAX_LAUNCHES: u32 = 3;

const STATUS_VERSION: &str = "rr_update_version";
const STATUS_STATE: &str = "rr_update_state";
const STATUS_ERROR: &str = "rr_update_error";
const STATUS_LAUNCHES: &str = "rr_update_launches";
const INSTALLING: &str = "installing";
const INSTALLED: &str = "installed";
const FAILED: &str = "failed";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Refused {
    ManifestFetch,
    ManifestInvalid,
    Signature,
    WrongApp,
    WrongFlavor,
    WrongPlatform,
    NotNewer,
    Download,
    GaveUp,
}

impl Refused {
    fn code(self) -> &'static str {
        match self {
            Refused::ManifestFetch => "manifest_fetch",
            Refused::ManifestInvalid => "manifest_invalid",
            Refused::Signature => "signature",
            Refused::WrongApp => "wrong_app",
            Refused::WrongFlavor => "wrong_flavor",
            Refused::WrongPlatform => "wrong_platform",
            Refused::NotNewer => "not_newer",
            Refused::Download => "download",
            Refused::GaveUp => "gave_up",
        }
    }
}

/// What a manifest has to be made out to.
struct Target<'a> {
    app: &'a str,
    flavor: &'a str,
    arch: &'a str,
    version: Number,
}

#[derive(Debug, PartialEq)]
struct Package {
    version: String,
    size: u64,
    sha256: String,
}

fn keys(build: Option<&str>) -> Vec<sign::PublicKey> {
    build
        .unwrap_or_default()
        .split(',')
        .filter_map(|key| STANDARD.decode(key.trim()).ok())
        .filter_map(|key| sign::PublicKey::from_slice(&key))
        .collect()
}

/// Whether this build updates itself: it needs the publishing key and its
/// own version, and it is the managed agent, not the technician's application.
pub fn enabled() -> bool {
    !keys(BUILD_KEYS).is_empty()
        && rr_version::current().is_some()
        && !crate::rr_brand::is_technician()
}

fn is_plain_exe_name(name: &str) -> bool {
    name.len() > 4
        && name.len() <= 128
        && name.to_ascii_lowercase().ends_with(".exe")
        && !name.contains(['/', '\\', ':'])
}

/// The package a signed manifest describes, when the signature is by one of
/// `keys` and the manifest is made out to `target` with a greater version.
/// Nothing in the manifest is looked at before the signature holds.
fn check(envelope: &[u8], keys: &[sign::PublicKey], target: &Target) -> Result<Package, Refused> {
    let envelope: Value = serde_json::from_slice(envelope).map_err(|_| Refused::ManifestInvalid)?;
    let field = |name: &str| {
        envelope[name]
            .as_str()
            .and_then(|text| STANDARD.decode(text).ok())
            .ok_or(Refused::ManifestInvalid)
    };
    let manifest = field("manifest")?;
    let signature =
        sign::Signature::from_bytes(&field("sig")?).map_err(|_| Refused::ManifestInvalid)?;
    let signed = [SIGNATURE_CONTEXT, &manifest[..]].concat();
    if !keys
        .iter()
        .any(|key| sign::verify_detached(&signature, &signed, key))
    {
        return Err(Refused::Signature);
    }

    let manifest: Value = serde_json::from_slice(&manifest).map_err(|_| Refused::ManifestInvalid)?;
    let text = |name: &str| manifest[name].as_str().ok_or(Refused::ManifestInvalid);
    if manifest["v"].as_u64() != Some(MANIFEST_VERSION) {
        return Err(Refused::ManifestInvalid);
    }
    if text("app")? != target.app {
        return Err(Refused::WrongApp);
    }
    if text("flavor")? != target.flavor {
        return Err(Refused::WrongFlavor);
    }
    if text("platform")? != PLATFORM || text("arch")? != target.arch {
        return Err(Refused::WrongPlatform);
    }
    let version = text("version")?;
    let number = rr_version::parse(version).ok_or(Refused::ManifestInvalid)?;
    let size = manifest["size"].as_u64().ok_or(Refused::ManifestInvalid)?;
    let sha256 = text("sha256")?;
    if size == 0
        || size > MAX_PACKAGE_BYTES
        || sha256.len() != 64
        || !sha256.bytes().all(|b| b.is_ascii_hexdigit())
        || !is_plain_exe_name(text("file")?)
    {
        return Err(Refused::ManifestInvalid);
    }
    if number <= target.version {
        return Err(Refused::NotNewer);
    }
    Ok(Package {
        version: version.to_owned(),
        size,
        sha256: sha256.to_ascii_lowercase(),
    })
}

/// The version and ticket of an announcement worth acting on: well formed
/// and for a version greater than `mine`.
fn wanted(announcement: &Value, mine: Number) -> Option<(String, String)> {
    let version = announcement["version"].as_str()?;
    let ticket = announcement["ticket"].as_str()?;
    let ticket_ok = (16..=256).contains(&ticket.len())
        && ticket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    (ticket_ok && rr_version::parse(version)? > mine).then(|| (version.to_owned(), ticket.to_owned()))
}

/// How many times the installer was started for `version`, from the stored
/// `<version>:<count>`.
fn launches(stored: &str, version: &str) -> u32 {
    stored
        .rsplit_once(':')
        .filter(|(stored_version, _)| *stored_version == version)
        .and_then(|(_, count)| count.parse().ok())
        .unwrap_or(0)
}

/// The last attempt as the portal is told. Running the attempted version, or
/// a later one, is the only proof it was installed.
fn outcome(version: &str, state: &str, error: &str, mine: Option<Number>) -> Option<Value> {
    let attempted = rr_version::parse(version)?;
    if mine.map_or(false, |mine| mine >= attempted) {
        return Some(json!({ "version": version, "status": INSTALLED }));
    }
    match state {
        INSTALLING => Some(json!({ "version": version, "status": INSTALLING })),
        FAILED => Some(json!({ "version": version, "status": FAILED, "error": error })),
        _ => None,
    }
}

fn record(version: &str, state: &str, error: &str) {
    Status::set(STATUS_VERSION, version.to_owned());
    Status::set(STATUS_STATE, state.to_owned());
    Status::set(STATUS_ERROR, error.to_owned());
}

pub fn fill_heartbeat(body: &mut Value) {
    if !enabled() {
        return;
    }
    if let Some(report) = outcome(
        &Status::get(STATUS_VERSION),
        &Status::get(STATUS_STATE),
        &Status::get(STATUS_ERROR),
        rr_version::current(),
    ) {
        body["rr_update"] = report;
    }
}

/// The heartbeat answer's `rr_update`.
pub fn announced(_announcement: &Value) {
    #[cfg(target_os = "windows")]
    service::announced(_announcement);
}

#[cfg(target_os = "windows")]
mod service {
    use super::*;
    use hbb_common::{bail, config::Config, log, ResultType};
    use std::{
        io::Read,
        sync::{
            atomic::{AtomicBool, Ordering},
            Mutex,
        },
        time::{Duration, Instant},
    };

    const MANIFEST_PATH: &str = "/api/rr/update/manifest?t=";
    const PACKAGE_PATH: &str = "/api/rr/update/file?t=";
    const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
    /// Wait after an attempt, whatever its outcome, while the portal keeps
    /// announcing the version in every heartbeat.
    const RETRY_INTERVAL: Duration = Duration::from_secs(30 * 60);

    static BUSY: AtomicBool = AtomicBool::new(false);
    static NOT_BEFORE: Mutex<Option<Instant>> = Mutex::new(None);

    pub fn announced(announcement: &Value) {
        if !enabled() || !crate::is_server() || !crate::platform::is_installed() {
            return;
        }
        let Some(mine) = rr_version::current() else {
            return;
        };
        let Some((version, ticket)) = wanted(announcement, mine) else {
            return;
        };
        if !crate::updater::has_no_active_conns() {
            return;
        }
        if NOT_BEFORE
            .lock()
            .unwrap()
            .map_or(false, |at| Instant::now() < at)
        {
            return;
        }
        if BUSY.swap(true, Ordering::SeqCst) {
            return;
        }
        std::thread::spawn(move || {
            if let Err(refused) = run(&ticket, mine) {
                log::warn!("Right Remote update to {version} refused: {}", refused.code());
                record(&version, FAILED, refused.code());
            }
            *NOT_BEFORE.lock().unwrap() = Some(Instant::now() + RETRY_INTERVAL);
            BUSY.store(false, Ordering::SeqCst);
        });
    }

    fn fetch(url: &str) -> ResultType<Vec<u8>> {
        let client = crate::hbbs_http::create_http_client_with_url_strict(url)?;
        let response = client.get(url).timeout(FETCH_TIMEOUT).send()?;
        if !response.status().is_success() {
            bail!("HTTP status {}", response.status());
        }
        let mut bytes = Vec::new();
        response
            .take(MAX_ENVELOPE_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_ENVELOPE_BYTES {
            bail!("answer too long");
        }
        Ok(bytes)
    }

    fn run(ticket: &str, mine: Number) -> Result<(), Refused> {
        let api = crate::common::get_api_server(
            Config::get_option("api-server"),
            Config::get_option("custom-rendezvous-server"),
        );
        let envelope = fetch(&format!("{api}{MANIFEST_PATH}{ticket}")).map_err(|err| {
            log::warn!("Right Remote update: manifest not fetched: {err}");
            Refused::ManifestFetch
        })?;
        let app = crate::get_app_name();
        let target = Target {
            app: &app,
            flavor: crate::rr_brand::flavor_name(),
            arch: std::env::consts::ARCH,
            version: mine,
        };
        let package = check(&envelope, &keys(BUILD_KEYS), &target)?;
        let launched = launches(&Status::get(STATUS_LAUNCHES), &package.version);
        if launched >= MAX_LAUNCHES {
            return Err(Refused::GaveUp);
        }
        let file = std::env::temp_dir().join(format!(
            "{}-update-{}.exe",
            app.to_lowercase(),
            package.version
        ));
        crate::updater::rr_fetch_package(
            &format!("{api}{PACKAGE_PATH}{ticket}"),
            &file,
            package.size,
            &package.sha256,
        )
        .map_err(|err| {
            log::warn!("Right Remote update: package not fetched: {err}");
            Refused::Download
        })?;
        // The package stays cached for the next announcement.
        if !crate::updater::has_no_active_conns() {
            return Ok(());
        }
        Status::set(
            STATUS_LAUNCHES,
            format!("{}:{}", package.version, launched + 1),
        );
        record(&package.version, INSTALLING, "");
        crate::updater::rr_install_package(&package.version, &file, &package.sha256);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made with tools/rr_sign_update.py from a throwaway key: version 11,
    // flavor "cliente", x86_64, 5000 bytes.
    const KEY: &str = "ZarE+MsjOVaWr6xEEiQr4SnIOhGPXa+tAwQnLWlUF6o=";
    const ENVELOPE: &str = r#"{"manifest": "eyJ2IjoxLCJhcHAiOiJSaWdodFJlbW90ZSIsImZsYXZvciI6ImNsaWVudGUiLCJwbGF0Zm9ybSI6IndpbmRvd3MiLCJhcmNoIjoieDg2XzY0IiwidmVyc2lvbiI6IjExIiwiZmlsZSI6IlJpZ2h0UmVtb3RlLWluc3RhbGwuZXhlIiwic2l6ZSI6NTAwMCwic2hhMjU2IjoiZWE0MmNmMjI1ZWM0ODE2NmE2ZGY5MjdmYjZhMTljOGZlMGI4MDg2NTZiMGViOTUwYTc0Mzg2ZDczOWQxMjc4MCIsImRhdGUiOiIyMDI2LTEyLTI1In0=", "sig": "spRhxvP2JIDiGrEPiIP2G9yM3ZwSkg/UEiDm4qUpMAjFc+Ob7Rv9JGors+ko+Adhe+S/U00fVY/f2eMZdZ+BBw=="}"#;

    fn target(version: &str) -> Target<'static> {
        Target {
            app: "RightRemote",
            flavor: "cliente",
            arch: "x86_64",
            version: rr_version::parse(version).unwrap(),
        }
    }

    fn sealed(manifest: Value) -> (String, Vec<sign::PublicKey>) {
        let (public, secret) = sign::gen_keypair();
        let manifest = manifest.to_string().into_bytes();
        let signature = sign::sign_detached(&[SIGNATURE_CONTEXT, &manifest[..]].concat(), &secret);
        let envelope = json!({
            "manifest": STANDARD.encode(&manifest),
            "sig": STANDARD.encode(signature.to_bytes()),
        });
        (envelope.to_string(), vec![public])
    }

    fn manifest() -> Value {
        json!({"v": 1, "app": "RightRemote", "flavor": "cliente", "platform": "windows",
               "arch": "x86_64", "version": "11", "file": "RightRemote-install.exe",
               "size": 5000, "sha256": "ab".repeat(32), "date": "2026-12-25"})
    }

    fn refusal(manifest: Value) -> Refused {
        let (envelope, keys) = sealed(manifest);
        check(envelope.as_bytes(), &keys, &target("10")).unwrap_err()
    }

    #[test]
    fn package_signed_by_the_publishing_tool_is_accepted() {
        let package = check(ENVELOPE.as_bytes(), &keys(Some(KEY)), &target("10")).unwrap();
        assert_eq!(package.version, "11");
        assert_eq!(package.size, 5000);
        assert_eq!(
            package.sha256,
            "ea42cf225ec48166a6df927fb6a19c8fe0b808656b0eb950a74386d739d12780"
        );
    }

    #[test]
    fn spare_key_is_accepted_and_no_key_accepts_nothing() {
        let (other, _) = sign::gen_keypair();
        let two = format!("{}, {KEY}", STANDARD.encode(other.as_ref()));
        assert!(check(ENVELOPE.as_bytes(), &keys(Some(&two)), &target("10")).is_ok());
        for build in [None, Some(""), Some("not base64"), Some("AAAA")] {
            assert!(keys(build).is_empty());
        }
        assert_eq!(
            check(ENVELOPE.as_bytes(), &[], &target("10")),
            Err(Refused::Signature)
        );
    }

    #[test]
    fn another_signer_or_a_changed_manifest_is_refused() {
        let (other, _) = sign::gen_keypair();
        assert_eq!(
            check(ENVELOPE.as_bytes(), &[other], &target("10")),
            Err(Refused::Signature)
        );
        // Same signature over a manifest that claims version 12.
        let mut envelope: Value = serde_json::from_str(ENVELOPE).unwrap();
        let forged = String::from_utf8(STANDARD.decode(envelope["manifest"].as_str().unwrap()).unwrap())
            .unwrap()
            .replace("\"version\":\"11\"", "\"version\":\"12\"");
        envelope["manifest"] = json!(STANDARD.encode(forged));
        assert_eq!(
            check(envelope.to_string().as_bytes(), &keys(Some(KEY)), &target("10")),
            Err(Refused::Signature)
        );
        // A signature made without this channel's context.
        let (public, secret) = sign::gen_keypair();
        let manifest = manifest().to_string().into_bytes();
        let envelope = json!({
            "manifest": STANDARD.encode(&manifest),
            "sig": STANDARD.encode(sign::sign_detached(&manifest, &secret).to_bytes()),
        });
        assert_eq!(
            check(envelope.to_string().as_bytes(), &[public], &target("10")),
            Err(Refused::Signature)
        );
    }

    #[test]
    fn same_or_older_version_is_refused() {
        let keys = keys(Some(KEY));
        assert_eq!(check(ENVELOPE.as_bytes(), &keys, &target("11")), Err(Refused::NotNewer));
        assert_eq!(check(ENVELOPE.as_bytes(), &keys, &target("12")), Err(Refused::NotNewer));
        assert_eq!(check(ENVELOPE.as_bytes(), &keys, &target("11.0.1")), Err(Refused::NotNewer));
        assert!(check(ENVELOPE.as_bytes(), &keys, &target("9")).is_ok());
    }

    #[test]
    fn manifest_for_another_flavor_app_or_machine_is_refused() {
        let with = |key: &str, value: &str| {
            let mut manifest = manifest();
            manifest[key] = json!(value);
            refusal(manifest)
        };
        assert_eq!(with("flavor", "tecnico"), Refused::WrongFlavor);
        assert_eq!(with("app", "RightRemoteTecnico"), Refused::WrongApp);
        assert_eq!(with("app", "RustDesk"), Refused::WrongApp);
        assert_eq!(with("platform", "linux"), Refused::WrongPlatform);
        assert_eq!(with("arch", "aarch64"), Refused::WrongPlatform);
    }

    #[test]
    fn malformed_manifest_is_refused() {
        let with = |key: &str, value: Value| {
            let mut manifest = manifest();
            manifest[key] = value;
            refusal(manifest)
        };
        assert_eq!(with("v", json!(2)), Refused::ManifestInvalid);
        assert_eq!(with("version", json!("11-beta")), Refused::ManifestInvalid);
        assert_eq!(with("version", json!(11)), Refused::ManifestInvalid);
        assert_eq!(with("size", json!(0)), Refused::ManifestInvalid);
        assert_eq!(with("size", json!(MAX_PACKAGE_BYTES + 1)), Refused::ManifestInvalid);
        assert_eq!(with("sha256", json!("abc")), Refused::ManifestInvalid);
        assert_eq!(with("sha256", json!("zz".repeat(32))), Refused::ManifestInvalid);
        assert_eq!(with("file", json!("..\\x.exe")), Refused::ManifestInvalid);
        assert_eq!(with("file", json!("update.msi")), Refused::ManifestInvalid);
        let keys = keys(Some(KEY));
        for envelope in ["", "{}", r#"{"manifest":"e30=","sig":"AAAA"}"#, r#"{"manifest":1}"#] {
            assert_eq!(
                check(envelope.as_bytes(), &keys, &target("10")),
                Err(Refused::ManifestInvalid),
                "{envelope}"
            );
        }
    }

    #[test]
    fn only_a_newer_version_with_a_plain_ticket_is_acted_on() {
        let mine = rr_version::parse("10").unwrap();
        let ticket = "kq3b7Yt0_-Zw9Qe1";
        assert_eq!(
            wanted(&json!({"version": "11", "ticket": ticket}), mine),
            Some(("11".to_owned(), ticket.to_owned()))
        );
        for version in ["10", "9", "10.0.0", "x", ""] {
            assert_eq!(wanted(&json!({"version": version, "ticket": ticket}), mine), None);
        }
        for ticket in ["short", "kq3b7Yt0_-Zw9Qe1&x=1", "kq3b7Yt0_-Zw9Qe1/..", "a b c d e f g h i j"] {
            assert_eq!(wanted(&json!({"version": "11", "ticket": ticket}), mine), None);
        }
        assert_eq!(wanted(&json!({"version": "11"}), mine), None);
        assert_eq!(wanted(&json!("11"), mine), None);
    }

    #[test]
    fn installer_launches_are_counted_per_version() {
        assert_eq!(launches("", "11"), 0);
        assert_eq!(launches("11:2", "11"), 2);
        assert_eq!(launches("11:2", "12"), 0);
        assert_eq!(launches("1.4.2:3", "1.4.2"), 3);
        assert_eq!(launches("11:x", "11"), 0);
    }

    #[test]
    fn portal_is_told_installed_only_when_the_version_is_running() {
        let v = |text: &str| rr_version::parse(text);
        assert_eq!(outcome("", "", "", v("10")), None);
        assert_eq!(
            outcome("11", INSTALLING, "", v("10")),
            Some(json!({"version": "11", "status": "installing"}))
        );
        assert_eq!(
            outcome("11", INSTALLING, "", v("11")),
            Some(json!({"version": "11", "status": "installed"}))
        );
        assert_eq!(
            outcome("11", FAILED, "download", v("12")),
            Some(json!({"version": "11", "status": "installed"}))
        );
        assert_eq!(
            outcome("11", FAILED, Refused::Signature.code(), v("10")),
            Some(json!({"version": "11", "status": "failed", "error": "signature"}))
        );
    }
}
