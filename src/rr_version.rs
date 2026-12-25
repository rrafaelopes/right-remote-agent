// Added by the Right Remote project on 2026-12-25.
// This file is part of a modified version of RustDesk, distributed under the
// AGPL-3.0 like the original.

//! Right Remote's own version, set by the build in `RR_VERSION`.
//!
//! Every build of this fork is RustDesk 1.5.5 underneath, so that number
//! cannot tell one build from the next. This one can: one to three numbers
//! separated by dots (`10`, `1.4`, `1.4.2`), compared number by number with a
//! missing one counting as zero. It is shown in the home window, sent to the
//! portal in the heartbeat (`rr_version`, with `rr_flavor`) and is what the
//! updater compares (`rr_update.rs`).

use serde_json::{json, Value};

const BUILD_VERSION: Option<&str> = option_env!("RR_VERSION");
const MAX_DIGITS: usize = 6;

pub type Number = [u32; 3];

pub fn parse(text: &str) -> Option<Number> {
    let mut number = [0; 3];
    let mut parts = 0;
    for part in text.split('.') {
        if parts == number.len()
            || part.is_empty()
            || part.len() > MAX_DIGITS
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        number[parts] = part.parse().ok()?;
        parts += 1;
    }
    Some(number)
}

fn valid(build: Option<&'static str>) -> Option<&'static str> {
    build.map(str::trim).filter(|text| parse(text).is_some())
}

/// This build's version as written, or `None` when the build set none.
pub fn text() -> Option<&'static str> {
    valid(BUILD_VERSION)
}

pub fn current() -> Option<Number> {
    text().and_then(parse)
}

pub fn fill_heartbeat(body: &mut Value) {
    if let Some(version) = text() {
        body["rr_version"] = json!(version);
        body["rr_flavor"] = json!(crate::rr_brand::flavor_name());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_ten_is_newer_than_build_nine() {
        assert!(parse("10") > parse("9"));
        assert!(parse("1.10") > parse("1.9"));
        assert!(parse("1.4.2") > parse("1.4"));
        assert!(parse("2") > parse("1.999.999"));
        assert_eq!(parse("2"), parse("2.0.0"));
        assert_eq!(parse("011"), parse("11"));
    }

    #[test]
    fn anything_but_dotted_numbers_is_no_version() {
        for text in ["", ".", "1.", ".1", "1..2", "1.2.3.4", "v10", "10-beta", "1 0", "-1"] {
            assert_eq!(parse(text), None, "{text}");
        }
        assert_eq!(parse("1234567"), None);
        assert_eq!(valid(None), None);
        assert_eq!(valid(Some("")), None);
        assert_eq!(valid(Some("rc1")), None);
        assert_eq!(valid(Some(" 10 ")), Some("10"));
    }
}
