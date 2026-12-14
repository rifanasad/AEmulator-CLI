//! Image profiles: the JSON files AEmulator keeps per machine.
//!
//! Two rules keep this safe to use on real machines:
//! - **Nothing is lost.** Profiles are edited as [`serde_json::Value`], so keys this tool has never heard of survive
//!   a `--write`. Only the keys a profile tunes are replaced.
//! - **Writes are atomic.** The new profile goes to a sibling temporary file and is renamed over the old one, so a
//!   killed process can never leave half a JSON document behind.

use crate::error::{msg, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// The fields the CLI displays or searches on. Everything else stays in the JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageSummary {
    pub id: String,
    pub name: String,
    pub release: String,
    pub api: i32,
    pub brand: String,
    pub model: String,
    pub skin: String,
    pub build_id: String,
    pub size_bytes: u64,
    pub last_boot_ms: u64,
    pub boot_stages: String,
    pub base_id: String,
}

impl ImageSummary {
    /// `Android 4.4.4 (API 19) (Build KOT49H)` — the same string the app shows.
    pub fn display_version(&self) -> String {
        let base = format!("Android {} (API {})", self.release, self.api);
        if self.build_id.is_empty() {
            base
        } else {
            format!("{base} (Build {})", self.build_id)
        }
    }

    pub fn from_json(doc: &Value) -> Self {
        let text = |key: &str| doc.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let num = |key: &str| doc.get(key).and_then(Value::as_i64).unwrap_or(0);
        ImageSummary {
            id: text("id"),
            name: text("name"),
            release: text("release"),
            api: num("api") as i32,
            brand: text("brand"),
            model: text("model"),
            skin: text("skin"),
            build_id: text("buildId"),
            size_bytes: num("sizeBytes").max(0) as u64,
            last_boot_ms: num("lastBootMs").max(0) as u64,
            boot_stages: text("bootStages"),
            base_id: text("baseId"),
        }
    }
}

/// An image profile on disk: its path and the parsed document.
#[derive(Debug, Clone)]
pub struct ImageDoc {
    pub path: PathBuf,
    pub doc: Value,
}

impl ImageDoc {
    pub fn summary(&self) -> ImageSummary {
        ImageSummary::from_json(&self.doc)
    }

    /// The settings object, or an empty one. The app stores settings under `settings`.
    pub fn settings(&self) -> Value {
        self.doc.get("settings").cloned().unwrap_or_else(|| serde_json::json!({}))
    }

    pub fn settings_mut(&mut self) -> &mut Value {
        // a document that is not an object cannot hold settings: start with an empty one instead of panicking
        if !self.doc.is_object() {
            self.doc = serde_json::json!({});
        }
        if self.doc.get("settings").is_none() {
            self.doc["settings"] = serde_json::json!({});
        }
        &mut self.doc["settings"]
    }
}

/// Reads and parses one profile. A path to a directory means its `image.json`.
pub fn load(path: &Path) -> Result<ImageDoc> {
    let file = if path.is_dir() {
        path.join("image.json")
    } else {
        path.to_path_buf()
    };
    let text = std::fs::read_to_string(&file).map_err(|e| Error::Message(format!("cannot read {}: {e}", file.display())))?;
    let doc: Value = serde_json::from_str(&text)?;
    Ok(ImageDoc { path: file, doc })
}

/// Every `*.json` file in a directory that looks like a machine profile (it has an `id` and an `api`).
/// Sorted by file name, so output is deterministic. Sub-directories are not entered.
pub fn discover(dir: &Path) -> Result<Vec<ImageDoc>> {
    let entries = std::fs::read_dir(dir).map_err(|e| Error::Message(format!("cannot read {}: {e}", dir.display())))?;
    let mut paths = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            paths.push(path);
        }
    }
    paths.sort();
    let mut out = Vec::new();
    for path in paths {
        if let Ok(doc) = load(&path) {
            if doc.doc.get("id").is_some() && doc.doc.get("api").is_some() {
                out.push(doc);
            }
        }
    }
    Ok(out)
}

/// Writes the document pretty-printed, through a temporary file and a rename.
pub fn save_atomic(doc: &ImageDoc) -> Result<()> {
    let tmp = doc.path.with_extension("json.aemu-tmp");
    let text = serde_json::to_string_pretty(&doc.doc)? + "\n";
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, &doc.path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        Error::Message(format!("cannot replace {}: {e}", doc.path.display()))
    })?;
    Ok(())
}

/// Resolves a machine reference: either a path to a profile, or an id inside a directory of profiles.
pub fn resolve(reference: &str, dir: &Path) -> Result<ImageDoc> {
    let path = Path::new(reference);
    if path.exists() {
        return load(path);
    }
    for doc in discover(dir)? {
        if doc.summary().id == reference {
            return Ok(doc);
        }
    }
    msg(format!(
        "no machine called '{reference}' (not a file, and not an id in {})",
        dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("aemu-image-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample() -> Value {
        json!({
            "id": "abc123", "name": "Xiaomi MI 2", "release": "4.4.4", "api": 19,
            "brand": "Xiaomi", "model": "MI 2", "skin": "MIUI 5", "buildId": "KOT49H",
            "sizeBytes": 1024, "lastBootMs": 41000, "bootStages": "zygote 9.4 s",
            "settings": {"fbHz": 60, "wifiSsid": "home"}
        })
    }

    #[test]
    fn summary_reads_the_labels() {
        let summary = ImageSummary::from_json(&sample());
        assert_eq!("Android 4.4.4 (API 19) (Build KOT49H)", summary.display_version());
        assert_eq!("abc123", summary.id);
        assert_eq!(1024, summary.size_bytes);
        assert_eq!("zygote 9.4 s", summary.boot_stages);
        // a machine without a build id has no dangling parentheses
        let bare = ImageSummary::from_json(&json!({"release": "2.2", "api": 8}));
        assert_eq!("Android 2.2 (API 8)", bare.display_version());
    }

    #[test]
    fn writes_preserve_unknown_keys_and_are_atomic() {
        let dir = scratch("write");
        let path = dir.join("image.json");
        std::fs::write(&path, sample().to_string()).unwrap();
        let mut doc = load(&path).unwrap();
        doc.settings_mut()["fbHz"] = Value::from(30);
        save_atomic(&doc).unwrap();
        let back: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(Some(30), back["settings"]["fbHz"].as_i64().map(|v| v as i32));
        assert_eq!(Some("home"), back["settings"]["wifiSsid"].as_str());
        assert_eq!(Some("MIUI 5"), back["skin"].as_str());
        assert!(!dir.join("image.json.aemu-tmp").exists(), "no temporary file left");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn discover_finds_profiles_and_ignores_other_json() {
        let dir = scratch("discover");
        std::fs::write(dir.join("b.json"), sample().to_string()).unwrap();
        std::fs::write(dir.join("a.json"), sample().to_string()).unwrap();
        std::fs::write(dir.join("notes.json"), json!({"hello": "world"}).to_string()).unwrap();
        std::fs::write(dir.join("readme.txt"), "not json").unwrap();
        let docs = discover(&dir).unwrap();
        assert_eq!(2, docs.len());
        assert!(docs[0].path.ends_with("a.json"), "sorted by name");
        assert!(resolve("abc123", &dir).is_ok());
        assert!(resolve("missing", &dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_missing_file_is_an_explained_error() {
        let err = load(Path::new("/nonexistent/aemu/image.json")).unwrap_err();
        assert!(err.to_string().contains("cannot read"), "{err}");
    }
}
