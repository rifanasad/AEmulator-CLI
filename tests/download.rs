use aemu_cli::catalog::MAX_CATALOG_BYTES;
use aemu_cli::download::{download_to_cache, fetch_catalog, sanitize_download_name, DownloadRequest, HttpClient, HttpResponse};
use aemu_cli::Error;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;

#[derive(Clone)]
struct FakeResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct FakeClient {
    responses: RefCell<BTreeMap<String, FakeResponse>>,
    requests: RefCell<Vec<String>>,
}

impl FakeClient {
    fn insert(&self, url: &str, status: u16, headers: &[(&str, &str)], body: &[u8]) {
        let headers = headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.to_string()))
            .collect();
        self.responses.borrow_mut().insert(
            url.to_string(),
            FakeResponse {
                status,
                headers,
                body: body.to_vec(),
            },
        );
    }
}

impl HttpClient for FakeClient {
    fn get(&self, url: &str, _accept: &str) -> Result<HttpResponse, Error> {
        self.requests.borrow_mut().push(url.to_string());
        let response = self
            .responses
            .borrow()
            .get(url)
            .cloned()
            .ok_or_else(|| Error::new(format!("no fake response for {url}")))?;
        Ok(HttpResponse {
            status: response.status,
            headers: response.headers,
            body: Box::new(Cursor::new(response.body)),
        })
    }
}

fn temporary_directory(name: &str) -> PathBuf {
    let directory = std::env::temp_dir().join(format!("aemu-download-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn catalog_fetch_follows_relative_redirects_and_enforces_its_limit() {
    let client = FakeClient::default();
    client.insert("https://example.com/api", 302, &[("Location", "/api/roms")], b"");
    client.insert("https://example.com/api/roms", 200, &[], br#"{"roms":[]}"#);
    let catalog = fetch_catalog(&client, "https://example.com/api").unwrap();
    assert!(catalog.roms.is_empty());
    assert_eq!(2, client.requests.borrow().len());

    let oversized = vec![b' '; MAX_CATALOG_BYTES + 1];
    client.insert("https://example.com/large", 200, &[], &oversized);
    assert!(fetch_catalog(&client, "https://example.com/large").is_err());
}

#[test]
fn https_redirect_to_http_is_rejected_before_the_second_request() {
    let client = FakeClient::default();
    client.insert(
        "https://example.com/rom.zip",
        302,
        &[("Location", "http://example.com/rom.zip")],
        b"",
    );
    let request = DownloadRequest {
        url: "https://example.com/rom.zip".to_string(),
        file_name: None,
        sha256: None,
    };
    let directory = temporary_directory("downgrade");
    let error = download_to_cache(&client, &request, &directory, &mut |_| {}).unwrap_err();
    assert!(error.to_string().contains("downgraded"));
    assert_eq!(1, client.requests.borrow().len());
    assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn a_valid_download_streams_to_part_then_renames_with_size_and_hash_verified() {
    let client = FakeClient::default();
    client.insert(
        "https://example.com/rom.zip",
        200,
        &[("Content-Length", "3"), ("Content-Type", "application/octet-stream")],
        b"abc",
    );
    let request = DownloadRequest {
        url: "https://example.com/rom.zip".to_string(),
        file_name: None,
        sha256: Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string()),
    };
    let directory = temporary_directory("valid");
    let mut events = Vec::new();
    let mut progress = |event| events.push(event);
    let downloaded = download_to_cache(&client, &request, &directory, &mut progress).unwrap();
    assert_eq!(3, downloaded.bytes);
    assert_eq!(b"abc", std::fs::read(&downloaded.path).unwrap().as_slice());
    assert_eq!("rom.zip", downloaded.path.file_name().unwrap().to_str().unwrap());
    assert!(!directory.join("rom.zip.part").exists());
    assert_eq!(Some(3), events.last().map(|event| event.done));
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn short_bodies_and_wrong_hashes_leave_no_importable_file_or_partial() {
    let client = FakeClient::default();
    client.insert("https://example.com/short.zip", 200, &[("Content-Length", "4")], b"abc");
    client.insert("https://example.com/wrong.zip", 200, &[("Content-Length", "3")], b"abc");
    let directory = temporary_directory("failures");
    let short = DownloadRequest {
        url: "https://example.com/short.zip".to_string(),
        file_name: None,
        sha256: None,
    };
    assert!(download_to_cache(&client, &short, &directory, &mut |_| {}).is_err());
    let wrong = DownloadRequest {
        url: "https://example.com/wrong.zip".to_string(),
        file_name: None,
        sha256: Some("00".repeat(32)),
    };
    assert!(download_to_cache(&client, &wrong, &directory, &mut |_| {}).is_err());
    assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn html_and_text_responses_are_not_saved_as_firmware() {
    let client = FakeClient::default();
    client.insert(
        "https://example.com/rom.zip",
        200,
        &[("Content-Type", "text/html")],
        b"<html></html>",
    );
    let request = DownloadRequest {
        url: "https://example.com/rom.zip".to_string(),
        file_name: None,
        sha256: None,
    };
    let directory = temporary_directory("html");
    assert!(download_to_cache(&client, &request, &directory, &mut |_| {}).is_err());
    assert!(std::fs::read_dir(&directory).unwrap().next().is_none());
    let _ = std::fs::remove_dir_all(directory);
}

#[test]
fn download_names_are_basenames_with_bounded_safe_characters() {
    assert_eq!("bad_name.zip", sanitize_download_name("../../bad name.zip"));
    assert_eq!("rom-download.bin", sanitize_download_name(""));
    assert_eq!("rom-download.bin", sanitize_download_name(".."));
    assert_eq!(120, sanitize_download_name(&"a".repeat(200)).len());
}
