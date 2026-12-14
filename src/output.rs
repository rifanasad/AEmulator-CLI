//! Output helpers: aligned key/value lines and small tables, for humans and for scripts.
//!
//! Nothing clever: no colour codes embedded in data (so piping works), no external table crate, and every list is
//! printed in the order it was produced.

/// `key: value`, with the keys padded to the longest one.
pub fn key_values(rows: &[(String, String)]) -> String {
    let width = rows.iter().map(|(k, _)| k.chars().count()).max().unwrap_or(0);
    rows.iter()
        .map(|(k, v)| format!("{k:<width$}: {v}", width = width))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A plain-text table with two-space separators. Column widths are character counts, not byte counts.
pub fn table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let line = |cells: &[String]| -> String {
        cells
            .iter()
            .enumerate()
            .map(|(i, cell)| {
                let width = widths.get(i).copied().unwrap_or(0);
                let padding = width.saturating_sub(cell.chars().count());
                format!("{cell}{}", " ".repeat(padding))
            })
            .collect::<Vec<_>>()
            .join("  ")
            .trim_end()
            .to_string()
    };
    let mut out = vec![line(&headers.iter().map(|h| h.to_string()).collect::<Vec<_>>())];
    out.push(widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>().join("  "));
    out.extend(rows.iter().map(|row| line(row)));
    out.join("\n")
}

/// Bytes as `12.4 MB`, for image sizes and for the binary-size report in CI.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_aligned() {
        let text = key_values(&[("name".into(), "aemu".into()), ("id".into(), "abc123".into())]);
        assert_eq!("name: aemu\nid  : abc123", text);
    }

    #[test]
    fn tables_pad_columns_and_keep_order() {
        let text = table(
            &["NAME", "API"],
            &[vec!["KitKat".into(), "19".into()], vec!["A".into(), "8".into()]],
        );
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!("NAME    API", lines[0]);
        assert_eq!("KitKat  19", lines[2]);
        assert_eq!("A       8", lines[3]);
    }

    #[test]
    fn sizes_are_human_readable() {
        assert_eq!("0 B", human_bytes(0));
        assert_eq!("512 B", human_bytes(512));
        assert_eq!("1.0 KB", human_bytes(1024));
        assert_eq!("12.4 MB", human_bytes(13_000_000));
    }
}
