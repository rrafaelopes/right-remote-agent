// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! Right Remote's own identity, so the agent installs beside the official
//! RustDesk without either one touching the other.
//!
//! Everything that names the application at run time (service, install
//! directory, executable, config and log directories, registry keys, URL
//! scheme, IPC pipes, tray mutex, shortcuts, firewall rule, window title)
//! is derived from `hbb_common::config::APP_NAME`. This is the mechanism
//! RustDesk's own custom clients use; here the name is fixed in the build
//! instead of read from a `custom.txt` signed by RustDesk.

/// Interpolated unquoted into the installer's scripts and used as the URL
/// scheme, so it has to stay within what `validate_install_app_name` accepts:
/// ASCII letters, digits, `-` and `_`. No space.
pub const APP_NAME: &str = "RightRemote";

/// The technician's application is a second flavor of this build
/// (`RR_FLAVOR=tecnico`). It only controls, and only a machine the portal
/// sent it to (`rr_link.rs`). Its own name gives it its own install directory,
/// URL scheme and configuration, so it lives beside the agent on one machine.
pub const TECHNICIAN_APP_NAME: &str = "RightRemoteTecnico";
const FLAVOR: Option<&str> = option_env!("RR_FLAVOR");
const TECHNICIAN_FLAVOR: &str = "tecnico";

fn technician(flavor: Option<&str>) -> bool {
    flavor.map_or(false, |f| f.trim().eq_ignore_ascii_case(TECHNICIAN_FLAVOR))
}

pub fn is_technician() -> bool {
    technician(FLAVOR)
}

/// The flavor as the portal and the update manifest name it.
pub fn flavor_name() -> &'static str {
    if is_technician() {
        TECHNICIAN_FLAVOR
    } else {
        "cliente"
    }
}

/// What the technician's flavor pins on top of the agent's tables: it starts
/// sessions and never receives one, and it never asks for a password, since
/// the managed agent takes the portal's authorization instead (the value is
/// only a placeholder that keeps the password prompt from opening).
const TECHNICIAN_HARD_SETTINGS: &[(&str, &str)] = &[("conn-type", "outgoing")];
const TECHNICIAN_BUILTIN_SETTINGS: &[(&str, &str)] =
    &[("rr-flavor", TECHNICIAN_FLAVOR), ("default-connect-password", "-")];

/// The direct IP access server (TCP 21118) and the LAN discovery listener
/// (UDP 21119) use fixed ports the official RustDesk also binds, and neither
/// passes through the rendezvous server. This build never starts them.
pub const LOCAL_LISTENERS: bool = false;

/// The update check asks `api.rustdesk.com` and would install RustDesk's own
/// release over this agent. This build never makes the request.
pub const UPDATE_CHECK: bool = false;

/// "Switch sides" is the one outgoing session upstream still lets an
/// incoming-only client start: the controller asks and this machine connects
/// back to it. This build ignores the request.
pub const SWITCH_SIDES: bool = false;

/// Options pinned by the build. An overwritten option wins over the stored
/// value, cannot be saved (by the UI, `--option` or a server strategy) and
/// shows as a disabled control.
const PINNED_SETTINGS: &[(&str, &str)] = &[
    ("direct-server", "N"),
    ("enable-lan-discovery", "N"),
    ("allow-auto-update", "N"),
    // Registers with the rendezvous server over its TCP stream. Over UDP the
    // server hands a session request (WebRTC offer plus the authorization) to
    // the agent as one unacknowledged datagram, and a lost one fails the
    // attempt; the authorization would also cross that leg unencrypted.
    ("disable-udp", "Y"),
];
const PINNED_LOCAL_SETTINGS: &[(&str, &str)] = &[("enable-check-update", "N")];

/// The person at the managed machine does not configure the agent.
/// `disable-settings` removes the security, network and printer pages and the
/// password shortcut, and makes `--option`, `--password` and `--set-id`
/// refuse. `--config` (server and key, administrator only) still works: it is
/// how the installer points the agent at its server. Nothing here touches the
/// tray icon, the incoming session window or its disconnect button.
///
/// `conn-type=incoming`: a managed machine is accessed and never starts a
/// session. The home window loses the whole "Control Remote Desktop" side,
/// and `Client::start` refuses every outgoing session whatever asks for it
/// (`--connect`, the URL scheme, file transfer, port forward, terminal).
const PINNED_HARD_SETTINGS: &[(&str, &str)] =
    &[("disable-settings", "Y"), ("conn-type", "incoming")];
const PINNED_BUILTIN_SETTINGS: &[(&str, &str)] = &[
    ("hide-general-settings", "Y"),
    ("hide-security-settings", "Y"),
    ("hide-network-settings", "Y"),
    ("hide-remote-printer-settings", "Y"),
];

/// Set for the interface when the portal's authorization replaces the
/// password (`rr_auth::replaces_password`): the home window then shows no
/// password, since none opens a session.
const PASSWORD_FREE: &str = "rr-password-free";

/// Opening the installer package (a file named `...install.exe`, which the
/// packer turns into a lone `--install`) installs at once, behind the Windows
/// elevation prompt only, instead of showing the install page. Any other name
/// or argument keeps the usual behaviour, including `--install` asked from a
/// window opened under another name.
pub fn installs_on_open(args: &[String], launcher: &str) -> bool {
    matches!(args, [arg] if arg == "--install")
        && launcher.to_lowercase().ends_with("install.exe")
}

/// Full path of the package the person opened, set by the packer
/// (`libs/portable`) for the process it starts.
pub const LAUNCHER_PATH_ENV_KEY: &str = "RR_LAUNCHER_PATH";

/// The technician's application runs without installing when the person
/// opens the package under any name that is not the installer's: no
/// elevation, no service, no offer to install. Opening it once is enough for
/// the portal's links to reach it (`link_command`).
fn portable(technician: bool, launcher: Option<&str>) -> bool {
    technician
        && launcher.map_or(false, |path| {
            !path.trim().is_empty() && !path.to_lowercase().ends_with("install.exe")
        })
}

pub fn is_portable() -> bool {
    portable(
        is_technician(),
        std::env::var(LAUNCHER_PATH_ENV_KEY).ok().as_deref(),
    )
}

/// What Windows runs for a link of the application's scheme: the package
/// itself, since the extracted copy is rewritten by the next package opened.
pub fn link_command(launcher: &str) -> String {
    format!("\"{}\" \"%1\"", launcher)
}

/// Server the agent belongs to, embedded by the build from the environment
/// (`RR_SERVER_HOST`, `RR_SERVER_KEY`, `RR_SERVER_API`, `RR_SERVER_RELAY`) so
/// that installing needs no `--config` step. Unset or empty: nothing is
/// embedded and the server comes from the stored configuration, as before.
const SERVER_HOST: Option<&str> = option_env!("RR_SERVER_HOST");
const SERVER_KEY: Option<&str> = option_env!("RR_SERVER_KEY");
const SERVER_API: Option<&str> = option_env!("RR_SERVER_API");
const SERVER_RELAY: Option<&str> = option_env!("RR_SERVER_RELAY");

/// The embedded server as pinned options: it wins over a stored configuration
/// and over `--config`, so an agent configured for another server moves by
/// itself and nobody points this agent elsewhere. Changing server takes a new
/// build. Without a host nothing is pinned, whatever else is set: a key or an
/// API address alone must not be combined with someone else's server. With a
/// host all four are pinned, an unset one as empty (API and relay are then
/// derived from the host), so that no stored value of another server is used.
fn server_settings(
    host: Option<&'static str>,
    key: Option<&'static str>,
    api: Option<&'static str>,
    relay: Option<&'static str>,
) -> Vec<(&'static str, &'static str)> {
    let value = |v: Option<&'static str>| v.map_or("", str::trim);
    let host = value(host);
    if host.is_empty() {
        return Vec::new();
    }
    vec![
        ("custom-rendezvous-server", host),
        ("key", value(key)),
        ("api-server", value(api)),
        ("relay-server", value(relay)),
    ]
}

/// With an embedded server, a server spelled in the executable's file name
/// (`host=...,key=...`) is ignored: it would otherwise win over every option.
pub fn has_embedded_server() -> bool {
    !server_settings(SERVER_HOST, SERVER_KEY, SERVER_API, SERVER_RELAY).is_empty()
}

/// Returns `true` so the caller skips `custom.txt`: a file signed by RustDesk
/// must not rename or reconfigure this agent.
pub fn apply() -> bool {
    use hbb_common::config;
    let technician = is_technician();
    let app_name = if technician { TECHNICIAN_APP_NAME } else { APP_NAME };
    *config::APP_NAME.write().unwrap() = app_name.to_owned();
    let mut settings = config::OVERWRITE_SETTINGS.write().unwrap();
    for (k, v) in PINNED_SETTINGS {
        settings.insert(k.to_string(), v.to_string());
    }
    for (k, v) in server_settings(SERVER_HOST, SERVER_KEY, SERVER_API, SERVER_RELAY) {
        settings.insert(k.to_string(), v.to_string());
    }
    let mut local_settings = config::OVERWRITE_LOCAL_SETTINGS.write().unwrap();
    for (k, v) in PINNED_LOCAL_SETTINGS {
        local_settings.insert(k.to_string(), v.to_string());
    }
    let mut hard_settings = config::HARD_SETTINGS.write().unwrap();
    for (k, v) in PINNED_HARD_SETTINGS {
        hard_settings.insert(k.to_string(), v.to_string());
    }
    let mut builtin_settings = config::BUILTIN_SETTINGS.write().unwrap();
    for (k, v) in PINNED_BUILTIN_SETTINGS {
        builtin_settings.insert(k.to_string(), v.to_string());
    }
    if crate::rr_auth::enforced() {
        builtin_settings.insert(PASSWORD_FREE.to_owned(), "Y".to_owned());
    }
    if let Some(version) = crate::rr_version::text() {
        builtin_settings.insert("rr-version".to_owned(), version.to_owned());
    }
    if technician {
        for (k, v) in TECHNICIAN_HARD_SETTINGS {
            hard_settings.insert(k.to_string(), v.to_string());
        }
        for (k, v) in TECHNICIAN_BUILTIN_SETTINGS {
            builtin_settings.insert(k.to_string(), v.to_string());
        }
    }
    if is_portable() {
        hard_settings.insert("disable-installation".to_owned(), "Y".to_owned());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_name_is_safe_for_installer_scripts_and_differs_from_rustdesk() {
        assert!(APP_NAME.starts_with(|c: char| c.is_ascii_alphanumeric()));
        assert!(APP_NAME
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        assert!(!APP_NAME.eq_ignore_ascii_case("RustDesk"));
    }

    #[test]
    fn technician_flavor_has_its_own_name_and_only_controls() {
        assert!(technician(Some("tecnico")));
        assert!(technician(Some(" Tecnico ")));
        assert!(!technician(None));
        assert!(!technician(Some("")));
        assert!(!technician(Some("cliente")));
        assert!(!TECHNICIAN_APP_NAME.eq_ignore_ascii_case(APP_NAME));
        assert!(TECHNICIAN_APP_NAME.bytes().all(|b| b.is_ascii_alphanumeric()));
        assert!(TECHNICIAN_HARD_SETTINGS.contains(&("conn-type", "outgoing")));
    }

    #[test]
    fn rendezvous_registration_is_pinned_to_tcp() {
        assert!(PINNED_SETTINGS.contains(&("disable-udp", "Y")));
    }

    #[test]
    fn only_the_installer_package_installs_on_open() {
        let args = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let install = args(&["--install"]);
        assert!(installs_on_open(&install, "RightRemote-install.exe"));
        assert!(installs_on_open(&install, r"C:\Users\a\Downloads\RightRemote-Install.EXE"));
        assert!(!installs_on_open(&install, "RightRemote.exe"));
        assert!(!installs_on_open(&install, "right-remote-agent-1.5.5-x86_64.exe"));
        assert!(!installs_on_open(&args(&[]), "RightRemote-install.exe"));
        assert!(!installs_on_open(&args(&["--server"]), "RightRemote-install.exe"));
        assert!(!installs_on_open(&args(&["--install", "x"]), "RightRemote-install.exe"));
    }

    #[test]
    fn embedded_server_is_pinned_only_when_the_build_names_a_host() {
        assert!(server_settings(None, None, None, None).is_empty());
        assert!(server_settings(Some(""), Some("k"), Some("https://a"), Some("r")).is_empty());
        assert_eq!(
            server_settings(Some(" rr.example "), Some("k"), Some(""), None),
            vec![
                ("custom-rendezvous-server", "rr.example"),
                ("key", "k"),
                ("api-server", ""),
                ("relay-server", ""),
            ]
        );
        assert_eq!(
            server_settings(Some("h"), Some("k"), Some("https://a"), Some("r")),
            vec![
                ("custom-rendezvous-server", "h"),
                ("key", "k"),
                ("api-server", "https://a"),
                ("relay-server", "r"),
            ]
        );
    }

    #[test]
    fn agent_is_incoming_only_with_no_outgoing_exception() {
        assert!(PINNED_HARD_SETTINGS.contains(&("conn-type", "incoming")));
        assert!(!SWITCH_SIDES);
    }

    #[test]
    fn settings_are_locked_without_hiding_what_shows_a_session() {
        assert!(PINNED_HARD_SETTINGS.contains(&("disable-settings", "Y")));
        let pinned = PINNED_HARD_SETTINGS.iter().chain(PINNED_BUILTIN_SETTINGS);
        for (k, _) in pinned {
            assert!(!["hide-tray", "allow-hide-cm", "hide-stop-service"].contains(k));
            assert_ne!(*k, "allow-command-line-settings-when-settings-disabled");
        }
    }

    #[test]
    fn technician_package_runs_portable_unless_it_is_the_installer() {
        let package = Some("C:\\Users\\ana\\Downloads\\RightRemoteTecnico.exe");
        assert!(portable(true, package));
        assert!(portable(true, Some("D:\\x\\RightRemoteTecnico (1).exe")));
        assert!(!portable(true, Some("C:\\x\\RightRemoteTecnico-install.exe")));
        assert!(!portable(true, Some("C:\\x\\RightRemoteTecnico-INSTALL.EXE")));
        // Installed copy or the extracted executable run directly: no package.
        assert!(!portable(true, None));
        assert!(!portable(true, Some(" ")));
        // The agent is installed as a service; it has no portable mode.
        assert!(!portable(false, package));
    }

    #[test]
    fn link_opens_the_package_the_person_kept() {
        assert_eq!(
            link_command("C:\\Users\\ana\\Meus Downloads\\RightRemoteTecnico.exe"),
            "\"C:\\Users\\ana\\Meus Downloads\\RightRemoteTecnico.exe\" \"%1\""
        );
    }
}
