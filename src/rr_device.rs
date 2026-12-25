// Added by the Right Remote project on 2026-12-24.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! What the home window shows the person at the machine: the IPv4 address it
//! reaches the network with, and the name and group the portal knows it by.
//!
//! The portal sends name and group in the heartbeat response as
//! `rr_device: {name: string, group: string|null}`. The service keeps the
//! three values as options, which is how they reach the window process.

use hbb_common::config::Config;
use serde_json::Value;
use std::net::{IpAddr, UdpSocket};

pub const OPTION_IPV4: &str = "rr-device-ipv4";
pub const OPTION_NAME: &str = "rr-device-name";
pub const OPTION_GROUP: &str = "rr-device-group";

const MAX_LEN: usize = 120;

#[derive(Debug, PartialEq)]
struct Device {
    name: String,
    group: String,
}

/// One line of plain text: what the portal sends is shown on screen.
fn text(v: Option<&Value>) -> String {
    let s = v.and_then(Value::as_str).unwrap_or_default();
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    s.trim().chars().take(MAX_LEN).collect()
}

fn parse(rr_device: &Value) -> Option<Device> {
    let fields = rr_device.as_object()?;
    Some(Device {
        name: text(fields.get("name")),
        group: text(fields.get("group")),
    })
}

/// Called with the `rr_device` field of a heartbeat response.
pub fn store(rr_device: &Value) {
    let Some(device) = parse(rr_device) else {
        return;
    };
    set(OPTION_NAME, device.name);
    set(OPTION_GROUP, device.group);
}

fn set(key: &str, value: String) {
    if Config::get_option(key) != value {
        Config::set_option(key.to_owned(), value);
    }
}

/// The address of the interface the default route leaves through. Connecting
/// a UDP socket only picks the route; nothing is sent.
fn outbound_ipv4() -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    shown_ipv4(socket.local_addr().ok()?.ip())
}

fn shown_ipv4(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip.to_string()),
        _ => None,
    }
}

/// Called on every pass of the heartbeat loop, with or without a portal.
pub fn refresh_ipv4() {
    set(OPTION_IPV4, outbound_ipv4().unwrap_or_default());
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_name_and_group_from_the_heartbeat_field() {
        assert_eq!(
            parse(&json!({"name": " PC-Financeiro ", "group": "Matriz"})),
            Some(Device {
                name: "PC-Financeiro".to_owned(),
                group: "Matriz".to_owned()
            })
        );
        assert_eq!(
            parse(&json!({"name": "Servidor", "group": null})),
            Some(Device {
                name: "Servidor".to_owned(),
                group: String::new()
            })
        );
        assert_eq!(parse(&json!("PC")), None);
        assert_eq!(parse(&json!(null)), None);
    }

    #[test]
    fn shown_text_is_one_bounded_line() {
        let device = parse(&json!({"name": "a\nb\u{7}", "group": "g".repeat(500)})).unwrap();
        assert_eq!(device.name, "ab");
        assert_eq!(device.group.len(), MAX_LEN);
        assert_eq!(parse(&json!({"name": 7})).unwrap().name, "");
    }

    #[test]
    fn loopback_is_never_shown_as_the_machine_address() {
        assert_eq!(shown_ipv4("127.0.0.1".parse().unwrap()), None);
        assert_eq!(shown_ipv4("0.0.0.0".parse().unwrap()), None);
        assert_eq!(shown_ipv4("::1".parse().unwrap()), None);
        assert_eq!(
            shown_ipv4("192.168.10.7".parse().unwrap()),
            Some("192.168.10.7".to_owned())
        );
    }
}
