use aemu_cli::catalog::{parse_http_url, Catalog, MAX_CATALOG_BYTES};

#[test]
fn json_catalog_preserves_order_metadata_and_damaged_entry_warnings() {
    let catalog = Catalog::parse(
        br#"{
      "roms": [
        {
          "variant": "AOSP",
          "version_category": "Android 15",
          "name": "Pixel Clean",
          "rom_version": "15.0",
          "device": "Pixel 7",
          "submitted_by": "Alice",
          "download_url": "https://example.com/pixel.zip",
          "file_size_bytes": 123,
          "emulator_version": "1.2",
          "notes": "Weekly build"
        },
        {
          "name": "Broken Link",
          "device": "Tablet",
          "download_url": "https://user:pw@example.com/rom.zip"
        },
        {
          "name": "No Device",
          "device": "",
          "download_url": "https://example.com/ignored.zip"
        }
      ]
    }"#,
    )
    .unwrap();
    assert_eq!(2, catalog.roms.len());
    assert_eq!(2, catalog.warnings.len());
    let first = &catalog.roms[0];
    assert_eq!("AOSP", first.variant);
    assert_eq!("Android 15", first.version_category);
    assert_eq!(Some(123), first.file_size_bytes);
    assert_eq!(Some("https://example.com/pixel.zip"), first.download_url.as_deref());
    assert_eq!(None, catalog.roms[1].download_url);
}

#[test]
fn search_is_case_insensitive_and_requires_every_term() {
    let catalog = Catalog::parse(
        br#"{
      "roms": [
        {"name":"Pixel Clean","device":"Pixel 7","rom_version":"15","notes":"Weekly build"},
        {"name":"Pixel Other","device":"Pixel 7","rom_version":"14","notes":"Monthly build"}
      ]
    }"#,
    )
    .unwrap();
    assert_eq!(1, catalog.search("PIXEL weekly").len());
    assert_eq!("Pixel Clean", catalog.search("pixel WEEKLY")[0].name);
    assert_eq!(2, catalog.search("pixel build").len());
    assert!(catalog.search("pixel absent").is_empty());
    assert!(catalog.search("").is_empty());
    assert!(catalog.search(" \t ").is_empty());
}

#[test]
fn legacy_rom_list_keeps_sections_status_and_semicolons_in_urls() {
    let input = concat!(
        "# MOTD\n",
        "[Factory];comment;https://source.example\n",
        "Pixel 7;15;Stock;2;Stable;https://example.com/rom.tar.md5;download=1\n",
        "Broken;14;Custom;x;bad;https://example.com/bad.zip\n"
    );
    let catalog = Catalog::parse(input.as_bytes()).unwrap();
    assert_eq!(1, catalog.roms.len());
    assert_eq!(1, catalog.warnings.len());
    let rom = &catalog.roms[0];
    assert_eq!("Factory", rom.variant);
    assert_eq!("Pixel 7", rom.device);
    assert_eq!("15", rom.android);
    assert_eq!("Stock", rom.skin);
    assert_eq!(Some(2), rom.status);
    assert_eq!(Some("https://example.com/rom.tar.md5;download=1"), rom.download_url.as_deref());
    assert_eq!(1, catalog.search("factory STABLE").len());
}

#[test]
fn html_oversize_and_malformed_records_fail_safely() {
    assert!(Catalog::parse(b"<html>not a catalog</html>").is_err());
    assert!(Catalog::parse(&vec![b' '; MAX_CATALOG_BYTES + 1]).is_err());
    let catalog = Catalog::parse(br#"{"roms":[42,{"name":"x","device":""}]}"#).unwrap();
    assert!(catalog.roms.is_empty());
    assert_eq!(2, catalog.warnings.len());
}

#[test]
fn download_urls_reject_credentials_missing_hosts_and_other_schemes() {
    assert!(parse_http_url("https://user@example.com/rom.zip").is_err());
    assert!(parse_http_url("https://user:pw@example.com/rom.zip").is_err());
    assert!(parse_http_url("ftp://example.com/rom.zip").is_err());
    assert!(parse_http_url("https:///missing-host").is_err());
    assert_eq!(
        "https://example.com/a;b",
        parse_http_url("https://example.com/a;b").unwrap().as_str()
    );
}
