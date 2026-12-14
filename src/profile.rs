//! Performance profiles, ported from AEmulator Plus' `PerfProfile` and `PowerAdvice`.
//!
//! A profile is a set of settings, not a label: [`detect`] reads the settings back, so a hand-tuned machine reports
//! "custom" instead of a stale name. [`apply`] changes only the tuned keys and leaves everything else in the image
//! JSON alone.

use serde_json::Value;

/// Refresh-rate sentinel the app uses for "the phone's own maximum".
pub const HOST_REFRESH_RATE: i32 = -1;
pub const DEFAULT_REFRESH_RATE: i32 = 60;

/// The three presets. `Eco` also skips the boot animation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Eco,
    Balanced,
    Turbo,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Eco, Mode::Balanced, Mode::Turbo];

    pub fn id(self) -> &'static str {
        match self {
            Mode::Eco => "eco",
            Mode::Balanced => "balanced",
            Mode::Turbo => "turbo",
        }
    }

    pub fn parse(id: &str) -> Option<Mode> {
        Mode::ALL.into_iter().find(|m| m.id().eq_ignore_ascii_case(id.trim()))
    }
}

/// What a profile changes. `jit` and `hwui` stay on in every preset; they are compared so a machine that disabled
/// them is reported as custom rather than silently forced back on by [`detect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tune {
    pub fb_hz: i32,
    pub touch_hz: i32,
    pub full_dexopt: bool,
    pub memory_mode: &'static str,
    pub keep_screen_on: bool,
    pub skip_boot_animation: bool,
    pub jit: bool,
    pub hwui: bool,
}

pub fn tune(mode: Mode) -> Tune {
    match mode {
        Mode::Eco => Tune {
            fb_hz: 30,
            touch_hz: 45,
            full_dexopt: false,
            memory_mode: "aggressive",
            keep_screen_on: false,
            skip_boot_animation: true,
            jit: true,
            hwui: true,
        },
        Mode::Balanced => Tune {
            fb_hz: DEFAULT_REFRESH_RATE,
            touch_hz: 60,
            full_dexopt: false,
            memory_mode: "medium",
            keep_screen_on: true,
            skip_boot_animation: false,
            jit: true,
            hwui: true,
        },
        Mode::Turbo => Tune {
            fb_hz: HOST_REFRESH_RATE,
            touch_hz: 120,
            full_dexopt: true,
            memory_mode: "light",
            keep_screen_on: true,
            skip_boot_animation: false,
            jit: true,
            hwui: true,
        },
    }
}

fn bool_at(settings: &Value, key: &str, default: bool) -> bool {
    settings.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn int_at(settings: &Value, key: &str, default: i32) -> i32 {
    settings.get(key).and_then(Value::as_i64).map(|v| v as i32).unwrap_or(default)
}

fn str_at<'a>(settings: &'a Value, key: &str, default: &'a str) -> &'a str {
    settings.get(key).and_then(Value::as_str).unwrap_or(default)
}

/// The profile these settings follow, or `None` for a custom mix. Missing keys mean the app's defaults.
pub fn detect(settings: &Value) -> Option<Mode> {
    Mode::ALL.into_iter().find(|mode| {
        let t = tune(*mode);
        int_at(settings, "fbHz", DEFAULT_REFRESH_RATE) == t.fb_hz
            && int_at(settings, "touchHz", 60) == t.touch_hz
            && bool_at(settings, "fullDexopt", false) == t.full_dexopt
            && str_at(settings, "memoryMode", "medium") == t.memory_mode
            && bool_at(settings, "keepScreenOn", true) == t.keep_screen_on
            && bool_at(settings, "skipBootAnimation", false) == t.skip_boot_animation
            && bool_at(settings, "jit", true) == t.jit
            && bool_at(settings, "hwui", true) == t.hwui
    })
}

/// Applies the profile to a settings object. The object must be a JSON object; unknown keys are untouched.
pub fn apply(settings: &mut Value, mode: Mode) {
    let t = tune(mode);
    let Some(map) = settings.as_object_mut() else { return };
    map.insert("fbHz".into(), Value::from(t.fb_hz));
    map.insert("touchHz".into(), Value::from(t.touch_hz));
    map.insert("fullDexopt".into(), Value::from(t.full_dexopt));
    map.insert("memoryMode".into(), Value::from(t.memory_mode));
    map.insert("keepScreenOn".into(), Value::from(t.keep_screen_on));
    map.insert("skipBootAnimation".into(), Value::from(t.skip_boot_animation));
    map.insert("jit".into(), Value::from(t.jit));
    map.insert("hwui".into(), Value::from(t.hwui));
}

/// The profile a single tap applies next: Eco → Balanced → Turbo → Eco, and Eco for a custom mix.
pub fn next(settings: &Value) -> Mode {
    match detect(settings) {
        Some(Mode::Eco) => Mode::Balanced,
        Some(Mode::Balanced) => Mode::Turbo,
        Some(Mode::Turbo) | None => Mode::Eco,
    }
}

/// Hardware-only recommendation: under 4 GB is Eco, 8 GB and 8 cores is Turbo, anything unknown is Balanced.
pub fn recommend(host_mb: u64, cores: usize) -> Mode {
    if host_mb > 0 && host_mb < 4096 {
        Mode::Eco
    } else if host_mb >= 8192 && cores >= 8 {
        Mode::Turbo
    } else {
        Mode::Balanced
    }
}

/// Why a recommendation differs from the hardware-only one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    None,
    LowBattery,
    Hot,
}

/// Battery- and heat-aware advice, on top of [`recommend`].
///
/// Heat wins: a throttling phone gets *slower* from a heavier profile. Low battery only counts off charger, and
/// unknown values (−1) never change the answer.
pub fn recommend_with_power(base: Mode, battery_percent: i32, charging: bool, thermal_status: i32) -> (Mode, Reason) {
    const THERMAL_SEVERE: i32 = 3;
    const LOW_BATTERY: i32 = 25;
    if thermal_status >= THERMAL_SEVERE {
        return (Mode::Eco, Reason::Hot);
    }
    if !charging && (0..=LOW_BATTERY).contains(&battery_percent) {
        return (Mode::Eco, Reason::LowBattery);
    }
    (base, Reason::None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_profile_round_trips() {
        for mode in Mode::ALL {
            let mut settings = json!({});
            apply(&mut settings, mode);
            assert_eq!(Some(mode), detect(&settings), "apply/detect for {mode:?}");
        }
    }

    #[test]
    fn defaults_are_balanced() {
        assert_eq!(Some(Mode::Balanced), detect(&json!({})));
    }

    #[test]
    fn eco_saves_power_and_skips_the_animation() {
        let mut settings = json!({});
        apply(&mut settings, Mode::Eco);
        assert_eq!(Some(30), settings.get("fbHz").and_then(Value::as_i64).map(|v| v as i32));
        assert_eq!(Some(false), settings.get("keepScreenOn").and_then(Value::as_bool));
        assert_eq!(Some(true), settings.get("skipBootAnimation").and_then(Value::as_bool));
        assert_eq!(Some("aggressive"), settings.get("memoryMode").and_then(Value::as_str));
    }

    #[test]
    fn apply_leaves_everything_else_alone() {
        let mut settings = json!({"wifiSsid": "home", "custom": 42});
        apply(&mut settings, Mode::Turbo);
        assert_eq!(Some("home"), settings.get("wifiSsid").and_then(Value::as_str));
        assert_eq!(Some(42), settings.get("custom").and_then(Value::as_i64).map(|v| v as i32));
        assert_eq!(
            Some(HOST_REFRESH_RATE),
            settings.get("fbHz").and_then(Value::as_i64).map(|v| v as i32)
        );
    }

    #[test]
    fn one_changed_switch_means_custom() {
        let mut settings = json!({});
        apply(&mut settings, Mode::Turbo);
        settings["touchHz"] = Value::from(90);
        assert_eq!(None, detect(&settings));
        // and a custom mix starts the cycle at the cool end
        assert_eq!(Mode::Eco, next(&settings));
    }

    #[test]
    fn next_cycles() {
        let mut settings = json!({});
        apply(&mut settings, Mode::Eco);
        assert_eq!(Mode::Balanced, next(&settings));
        apply(&mut settings, Mode::Balanced);
        assert_eq!(Mode::Turbo, next(&settings));
        apply(&mut settings, Mode::Turbo);
        assert_eq!(Mode::Eco, next(&settings));
    }

    #[test]
    fn hardware_recommendation() {
        assert_eq!(Mode::Eco, recommend(3072, 8));
        assert_eq!(Mode::Balanced, recommend(6144, 8));
        assert_eq!(Mode::Balanced, recommend(12288, 6));
        assert_eq!(Mode::Turbo, recommend(12288, 8));
        assert_eq!(Mode::Balanced, recommend(0, 0));
    }

    #[test]
    fn power_advice_thresholds() {
        assert_eq!((Mode::Turbo, Reason::None), recommend_with_power(Mode::Turbo, 80, true, 0));
        assert_eq!((Mode::Eco, Reason::LowBattery), recommend_with_power(Mode::Turbo, 12, false, 0));
        assert_eq!((Mode::Eco, Reason::LowBattery), recommend_with_power(Mode::Balanced, 25, false, 0));
        assert_eq!((Mode::Turbo, Reason::None), recommend_with_power(Mode::Turbo, 12, true, 0));
        assert_eq!((Mode::Turbo, Reason::None), recommend_with_power(Mode::Turbo, 26, false, 0));
        assert_eq!((Mode::Turbo, Reason::None), recommend_with_power(Mode::Turbo, -1, false, 0));
        assert_eq!((Mode::Eco, Reason::Hot), recommend_with_power(Mode::Turbo, 90, true, 3));
        assert_eq!((Mode::Turbo, Reason::None), recommend_with_power(Mode::Turbo, 90, true, 2));
        assert_eq!((Mode::Eco, Reason::Hot), recommend_with_power(Mode::Turbo, 10, false, 4));
    }
}
