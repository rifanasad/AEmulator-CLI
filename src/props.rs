//! Boot properties, ported from AEmulator Plus' `GuestTimeZone` and `GuestLocale`.
//!
//! These are pure functions: the same input always produces the same `persist.sys.*` values, on the phone and here.
//! The CLI never guesses at a clock or a locale behind your back — you give it the zone and the offset, and it tells
//! you exactly what the guest will see.

use std::collections::BTreeMap;

/// `persist.sys.timezone` for a host zone id and its current offset in milliseconds.
///
/// A region id (`Asia/Jakarta`) is passed through, so the guest follows the same DST rules as the host. Anything
/// else falls back to a fixed offset — with **minute** precision, unlike the old whole-hour truncation that left
/// `Asia/Kolkata` 30 minutes and `Asia/Kathmandu` 45 minutes wrong.
pub fn time_zone_for(host_id: &str, offset_ms: i64) -> String {
    let id = host_id.trim();
    if is_region_id(id) {
        id.to_string()
    } else {
        fixed_offset(offset_ms)
    }
}

/// True for an Olson region id a guest's zoneinfo can resolve (`Area/Location`).
///
/// `Etc/...`, `SystemV/...` and `GMT...` are excluded: they are fixed offsets, so passing them through would keep the
/// DST problem. Empty ids, ids without a slash and ids with whitespace or punctuation are rejected too, because the
/// result is written into a property file.
pub fn is_region_id(id: &str) -> bool {
    if id.len() < 3 {
        return false;
    }
    let Some(slash) = id.find('/') else { return false };
    if slash == 0 || slash == id.len() - 1 {
        return false;
    }
    if id.starts_with("Etc/") || id.starts_with("SystemV/") {
        return false;
    }
    let area = &id[..slash];
    if area.eq_ignore_ascii_case("GMT") || area.eq_ignore_ascii_case("UT") || area.eq_ignore_ascii_case("UTC") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'/' || b == b'_' || b == b'-' || b == b'+')
}

/// A fixed-offset zone. Whole hours keep the POSIX `Etc/GMT±h` form (sign inverted, `Etc/GMT-7` = UTC+7);
/// fractional offsets become `GMT±HH:MM`, which keeps the minutes.
pub fn fixed_offset(offset_ms: i64) -> String {
    if offset_ms == 0 {
        return "Etc/GMT".to_string();
    }
    let minutes = offset_ms / 60_000;
    if minutes == 0 {
        return "Etc/GMT".to_string();
    }
    let hours = minutes / 60;
    if minutes % 60 == 0 {
        return if hours > 0 {
            format!("Etc/GMT-{hours}")
        } else {
            format!("Etc/GMT+{}", -hours)
        };
    }
    let sign = if minutes < 0 { '-' } else { '+' };
    let abs = minutes.abs();
    format!("GMT{sign}{:02}:{:02}", abs / 60, abs % 60)
}

/// The guest's locale properties for an Android API level.
///
/// 5.0+ reads `persist.sys.locale`; script subtags only where the framework understands them (7.0+). Older guests
/// read `persist.sys.language` and `persist.sys.country`. An invalid locale returns an empty map, so the firmware's
/// own default survives.
pub fn locale_properties(language: &str, country: &str, script: &str, api: i32) -> BTreeMap<String, String> {
    let lang = language.trim().to_lowercase();
    let region = country.trim().to_uppercase();
    let script = script.trim();
    let out = BTreeMap::new();
    if lang.len() < 2 || lang.len() > 8 || !lang.bytes().all(|b| b.is_ascii_alphabetic()) {
        return out;
    }
    if !region.is_empty() && (region.len() < 2 || region.len() > 3 || !region.bytes().all(|b| b.is_ascii_alphabetic())) {
        return out;
    }
    if !script.is_empty() && (script.len() != 4 || !script.bytes().all(|b| b.is_ascii_alphabetic())) {
        return out;
    }
    let mut out = BTreeMap::new();
    if api >= 21 {
        let mut tag = lang;
        if api >= 24 && !script.is_empty() {
            let mut chars = script.chars();
            let first = chars.next().unwrap_or_default().to_uppercase().to_string();
            tag.push('-');
            tag.push_str(&first);
            tag.push_str(&chars.as_str().to_lowercase());
        }
        if !region.is_empty() {
            tag.push('-');
            tag.push_str(&region);
        }
        out.insert("persist.sys.locale".to_string(), tag);
    } else {
        out.insert("persist.sys.language".to_string(), lang);
        if !region.is_empty() {
            out.insert("persist.sys.country".to_string(), region);
        }
    }
    out
}

/// Everything the CLI can put into a boot property set, in a stable order for diffing and testing.
#[derive(Debug, Clone)]
pub struct BootProps {
    pub zone_id: String,
    pub offset_ms: i64,
    pub language: String,
    pub country: String,
    pub script: String,
    pub api: i32,
    pub skip_boot_animation: bool,
}

impl Default for BootProps {
    fn default() -> Self {
        BootProps {
            zone_id: "Etc/GMT".into(),
            offset_ms: 0,
            language: "en".into(),
            country: "US".into(),
            script: String::new(),
            api: 30,
            skip_boot_animation: false,
        }
    }
}

/// The `key=value` set: time zone, locale, and optionally SurfaceFlinger's "no boot animation" switch.
pub fn boot_properties(options: &BootProps) -> BTreeMap<String, String> {
    let mut out = locale_properties(&options.language, &options.country, &options.script, options.api);
    out.insert(
        "persist.sys.timezone".to_string(),
        time_zone_for(&options.zone_id, options.offset_ms),
    );
    if options.skip_boot_animation {
        out.insert("debug.sf.nobootanimation".to_string(), "1".to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const H: i64 = 3_600_000;
    const M: i64 = 60_000;

    #[test]
    fn region_ids_reach_the_guest() {
        assert_eq!("Asia/Jakarta", time_zone_for("Asia/Jakarta", 7 * H));
        assert_eq!("Asia/Kolkata", time_zone_for("Asia/Kolkata", 5 * H + 30 * M));
        assert_eq!("Asia/Kathmandu", time_zone_for("Asia/Kathmandu", 5 * H + 45 * M));
        assert_eq!("America/St_Johns", time_zone_for("America/St_Johns", -(3 * H + 30 * M)));
        assert_eq!("Europe/Berlin", time_zone_for("Europe/Berlin", 2 * H));
    }

    #[test]
    fn fixed_offsets_keep_their_minutes() {
        assert_eq!("GMT+05:30", fixed_offset(5 * H + 30 * M));
        assert_eq!("GMT+05:45", fixed_offset(5 * H + 45 * M));
        assert_eq!("GMT-03:30", fixed_offset(-(3 * H + 30 * M)));
        assert_eq!("GMT+00:30", fixed_offset(30 * M));
        assert_eq!("Etc/GMT", fixed_offset(30_000));
    }

    #[test]
    fn whole_hours_keep_the_posix_form() {
        assert_eq!("Etc/GMT", fixed_offset(0));
        assert_eq!("Etc/GMT-7", fixed_offset(7 * H));
        assert_eq!("Etc/GMT+8", fixed_offset(-8 * H));
        assert_eq!("Etc/GMT+14", fixed_offset(-14 * H));
    }

    #[test]
    fn unusable_zone_ids_fall_back_to_the_offset() {
        for id in [
            "",
            "  ",
            "GMT",
            "UTC",
            "UT",
            "GMT+05:30",
            "Etc/GMT-5",
            "SystemV/AST4",
            "NoSlash",
            "/Jakarta",
            "Asia/",
            "Asia/Jakarta extra",
        ] {
            assert_eq!("Etc/GMT-7", time_zone_for(id, 7 * H), "id {id:?}");
        }
    }

    #[test]
    fn locale_depends_on_the_guest_api() {
        assert_eq!(
            Some(&"in-ID".to_string()),
            locale_properties("in", "ID", "", 21).get("persist.sys.locale")
        );
        assert_eq!(
            Some(&"sr-Latn-RS".to_string()),
            locale_properties("sr", "RS", "Latn", 24).get("persist.sys.locale")
        );
        // scripts are dropped where the framework cannot parse them
        assert_eq!(
            Some(&"sr-RS".to_string()),
            locale_properties("sr", "RS", "Latn", 21).get("persist.sys.locale")
        );
        let old = locale_properties("in", "ID", "", 19);
        assert_eq!(Some(&"in".to_string()), old.get("persist.sys.language"));
        assert_eq!(Some(&"ID".to_string()), old.get("persist.sys.country"));
        assert!(!old.contains_key("persist.sys.locale"));
    }

    #[test]
    fn malformed_locales_leave_the_firmware_default() {
        for bad in ["", " ", "e", "english123", "en US", "en;ro.debuggable=1", "en\npersist.sys.locale"] {
            assert!(locale_properties(bad, "US", "", 21).is_empty(), "language {bad:?}");
        }
        assert!(locale_properties("en", "U", "", 21).is_empty());
        assert!(locale_properties("en", "USA1", "", 21).is_empty());
        assert!(locale_properties("en", "US", "Latin", 24).is_empty());
    }

    #[test]
    fn boot_properties_are_complete_and_ordered() {
        let options = BootProps {
            zone_id: "Asia/Jakarta".into(),
            api: 30,
            skip_boot_animation: true,
            ..Default::default()
        };
        let props = boot_properties(&options);
        assert_eq!(Some(&"Asia/Jakarta".to_string()), props.get("persist.sys.timezone"));
        assert_eq!(Some(&"en-US".to_string()), props.get("persist.sys.locale"));
        assert_eq!(Some(&"1".to_string()), props.get("debug.sf.nobootanimation"));
        assert!(!boot_properties(&BootProps::default()).contains_key("debug.sf.nobootanimation"));
    }
}
