// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! First ID of a fresh install.
//!
//! `hbb_common` derives a new ID from the MAC address alone, so this agent
//! and an official RustDesk on the same machine would be born with the same
//! number, and the rendezvous server accepts both because the machine uuid
//! matches too. Here a fresh install gets an ID derived from the machine and
//! from this agent's own tag, in a range neither RustDesk generator uses.
//!
//! Only an install with no saved ID is touched. The ID is saved once and read
//! back afterwards, and the server-driven change (`Config::update_id`, on
//! `UUID_MISMATCH`) keeps working: it saves a random ID that is then kept.

/// RustDesk's MAC-derived IDs are at most `0x1FFF_FFFF` (536 870 911) and its
/// random replacement IDs are `1_000_000_000..2_000_000_000`.
const ID_MIN: u64 = 600_000_000;
const ID_MAX: u64 = 999_999_999;

const TAG: &[u8] = b"RightRemote/id/v1";

fn derive(machine_uuid: &[u8], mac: &[u8]) -> String {
    use hbb_common::sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(TAG);
    hasher.update((machine_uuid.len() as u64).to_be_bytes());
    hasher.update(machine_uuid);
    hasher.update(mac);
    let digest = hasher.finalize();
    let mut n = 0u64;
    for b in &digest[..8] {
        n = (n << 8) | *b as u64;
    }
    (ID_MIN + n % (ID_MAX - ID_MIN + 1)).to_string()
}

#[derive(Default, serde_derive::Deserialize)]
struct SavedId {
    #[serde(default)]
    id: String,
    #[serde(default)]
    enc_id: String,
}

fn has_saved_id(config_toml: &str) -> bool {
    hbb_common::toml::from_str::<SavedId>(config_toml)
        .map(|saved| !saved.id.is_empty() || !saved.enc_id.is_empty())
        .unwrap_or(false)
}

/// Must run after the app name is set (the config path depends on it) and
/// before anything registers with the rendezvous server.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn ensure() {
    use hbb_common::{config::Config, log, mac_address};
    let saved = std::fs::read_to_string(Config::file())
        .map(|text| has_saved_id(&text))
        .unwrap_or(false);
    if saved {
        return;
    }
    let mac = match mac_address::get_mac_address() {
        Ok(Some(mac)) => mac.bytes().to_vec(),
        _ => Vec::new(),
    };
    let id = derive(&hbb_common::get_uuid(), &mac);
    Config::set_id(&id);
    log::info!("No saved ID, generated {}", id);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_id_is_stable_and_outside_rustdesk_ranges() {
        let machines: [(&[u8], &[u8]); 4] = [
            (b"machine-one", &[0, 1, 2, 3, 4, 5]),
            (b"machine-two", &[0, 1, 2, 3, 4, 5]),
            (b"machine-one", &[0, 1, 2, 3, 4, 6]),
            (b"", &[]),
        ];
        let mut seen = std::collections::HashSet::new();
        for (uuid, mac) in machines {
            let id = derive(uuid, mac);
            assert_eq!(id, derive(uuid, mac));
            let n: u64 = id.parse().unwrap();
            assert!(n > 0x1FFF_FFFF && n < 1_000_000_000, "{n}");
            assert_eq!(id.len(), 9);
            assert!(seen.insert(id));
        }
    }

    #[test]
    fn only_a_config_without_id_counts_as_fresh() {
        assert!(!has_saved_id(""));
        assert!(!has_saved_id("id = ''\nenc_id = ''\npassword = 'x'\n"));
        assert!(!has_saved_id("not toml ["));
        assert!(has_saved_id("id = '111250585'\n"));
        assert!(has_saved_id("enc_id = '00abc'\nsalt = 's'\n"));
    }
}
