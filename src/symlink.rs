//! Shared bounded validation for guest-root symlink metadata.
//!
//! These helpers keep ext4 and archive/importer symlink targets on one safety path before any future host
//! materialization. They validate metadata only; no host symlink is created here.

use crate::error::{bail, Result};
use std::borrow::Cow;

pub const MAX_SYMLINK_TARGET_BYTES: u64 = 4096;

pub fn validate_target(target: &str, max_bytes: u64) -> Result<()> {
    let target_len = u64::try_from(target.len()).unwrap_or(u64::MAX);
    if target.is_empty() || target_len > max_bytes {
        return bail(format!("symlink target is empty or exceeds {max_bytes} bytes"));
    }
    if target.bytes().any(|byte| byte < 0x20 || byte == b'\\') {
        return bail("symlink target contains NUL, backslash, or an unsafe control character");
    }
    Ok(())
}

pub fn resolve_target(link: &str, target: &str) -> Result<String> {
    let parent = link.rsplit_once('/').map_or("", |(parent, _)| parent);
    let base: Cow<'_, str> = if let Some(stripped) = target.strip_prefix('/') {
        Cow::Borrowed(stripped)
    } else if parent.is_empty() {
        Cow::Borrowed(target)
    } else {
        Cow::Owned(format!("{parent}/{target}"))
    };
    let mut resolved: Vec<&str> = Vec::new();
    for segment in base.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if resolved.pop().is_none() {
                    return bail("symlink target escapes the guest root");
                }
            }
            segment => resolved.push(segment),
        }
    }
    if resolved.is_empty() {
        return bail("symlink target has no usable path");
    }
    Ok(resolved.join("/"))
}

pub fn validate_target_for_link(link: &str, target: &str, max_bytes: u64) -> Result<()> {
    validate_target(target, max_bytes)?;
    resolve_target(link, target)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::MAX_SYMLINK_TARGET_BYTES;
    use super::{resolve_target, validate_target};

    #[test]
    fn target_validation_rejects_unsafe_values() {
        assert!(validate_target("", MAX_SYMLINK_TARGET_BYTES).is_err());
        assert!(validate_target(&"a".repeat(4097), MAX_SYMLINK_TARGET_BYTES).is_err());
        assert!(validate_target("/bin/sh\0", MAX_SYMLINK_TARGET_BYTES).is_err());
        assert!(validate_target("..\\escape", MAX_SYMLINK_TARGET_BYTES).is_err());
        assert!(validate_target("/bin/sh\n", MAX_SYMLINK_TARGET_BYTES).is_err());
        assert!(validate_target("/system/bin/mksh", MAX_SYMLINK_TARGET_BYTES).is_ok());
    }

    #[test]
    fn target_resolution_is_relative_to_the_link_parent() {
        assert_eq!(resolve_target("system/bin/sh", "mksh").unwrap(), "system/bin/mksh");
        assert_eq!(resolve_target("system/bin/sh", "../mksh").unwrap(), "system/mksh");
        assert_eq!(resolve_target("system/bin/sh", "/system/bin/mksh").unwrap(), "system/bin/mksh");
        assert!(resolve_target("system/bin/sh", "../../../etc").is_err());
        assert!(resolve_target("link", "../escape").is_err());
    }
}
