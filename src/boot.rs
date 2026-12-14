//! Fast-boot preparation: the settings that make the *next* guest boot cheaper, and why.
//!
//! The CLI itself never boots anything — inspecting or tuning a machine is milliseconds of file work. What it can do
//! is remove the two avoidable costs of a guest start-up:
//!
//! 1. **The boot animation.** A full-screen renderer competing with the translated zygote for CPU while the system
//!    starts. Off, and SurfaceFlinger is told there is none (`debug.sf.nobootanimation=1`).
//! 2. **Full AOT at boot.** `fullDexopt` makes the first boot and every install slower to make later launches faster.
//!    JIT (`jit` on, `fullDexopt` off) is the right choice when what you want is a machine that is *up* quickly.
//!
//! Everything is explicit: [`plan`] returns the changes *and* the human-readable reasons, and nothing is written
//! unless the caller asked for it.

use crate::profile::{self, Mode};
use serde_json::Value;

/// One change to make, with the reason to show the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootChange {
    pub key: String,
    pub before: String,
    pub after: String,
    pub why: String,
}

/// The settings a fast boot wants, as a list of changes. Already-correct settings are not listed.
pub fn plan(settings: &Value) -> Vec<BootChange> {
    let wanted = [
        (
            "skipBootAnimation",
            Value::from(true),
            "no full-screen renderer competes with the zygote for the boot CPU",
        ),
        (
            "jit",
            Value::from(true),
            "JIT starts apps immediately; no ahead-of-time pass at boot",
        ),
        (
            "fullDexopt",
            Value::from(false),
            "full AOT makes the first boot and every install slower",
        ),
    ];
    let mut out = Vec::new();
    for (key, after, why) in wanted {
        let before = settings.get(key).cloned().unwrap_or(Value::Null);
        if before != after {
            out.push(BootChange {
                key: key.to_string(),
                before: match &before {
                    Value::Null => "default".to_string(),
                    other => other.to_string(),
                },
                after: after.to_string(),
                why: why.to_string(),
            });
        }
    }
    out
}

/// Applies [`plan`] to a settings object. Returns the changes that were made, for reporting.
pub fn apply(settings: &mut Value) -> Vec<BootChange> {
    let changes = plan(settings);
    for change in &changes {
        match change.key.as_str() {
            "skipBootAnimation" => settings["skipBootAnimation"] = Value::from(true),
            "jit" => settings["jit"] = Value::from(true),
            "fullDexopt" => settings["fullDexopt"] = Value::from(false),
            _ => {}
        }
    }
    changes
}

/// The profile whose tuned fields a fast boot does **not** contradict — Eco, which also skips the animation.
pub fn recommended_mode() -> Mode {
    profile::Mode::Eco
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_slow_boot_profile_produces_three_changes() {
        let settings = json!({"skipBootAnimation": false, "jit": false, "fullDexopt": true});
        let changes = plan(&settings);
        assert_eq!(3, changes.len());
        assert_eq!("skipBootAnimation", changes[0].key);
        assert_eq!("false", changes[0].before);
        assert_eq!("true", changes[0].after);
        assert!(changes.iter().all(|c| !c.why.is_empty()), "every change explains itself");
    }

    #[test]
    fn an_already_fast_machine_has_nothing_to_change() {
        assert!(plan(&json!({"skipBootAnimation": true, "jit": true, "fullDexopt": false})).is_empty());
    }

    #[test]
    fn apply_makes_the_machine_fast_and_is_idempotent() {
        let mut settings = json!({"jit": false, "fullDexopt": true, "wifiSsid": "home"});
        let first = apply(&mut settings);
        assert_eq!(3, first.len());
        assert_eq!(Some(true), settings["skipBootAnimation"].as_bool());
        assert_eq!(Some(true), settings["jit"].as_bool());
        assert_eq!(Some(false), settings["fullDexopt"].as_bool());
        assert_eq!(Some("home"), settings["wifiSsid"].as_str(), "unrelated settings survive");
        assert!(apply(&mut settings).is_empty(), "second run changes nothing");
    }

    #[test]
    fn the_fast_profile_is_eco() {
        assert_eq!(Mode::Eco, recommended_mode());
        assert!(profile::tune(recommended_mode()).skip_boot_animation);
    }
}
