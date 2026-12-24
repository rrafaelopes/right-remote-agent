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

/// The direct IP access server (TCP 21118) and the LAN discovery listener
/// (UDP 21119) use fixed ports the official RustDesk also binds, and neither
/// passes through the rendezvous server. This build never starts them.
pub const LOCAL_LISTENERS: bool = false;

/// Returns `true` so the caller skips `custom.txt`: a file signed by RustDesk
/// must not rename or reconfigure this agent.
pub fn apply() -> bool {
    *hbb_common::config::APP_NAME.write().unwrap() = APP_NAME.to_owned();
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
}
