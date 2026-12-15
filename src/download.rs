//! HTTP and download support for the ROM catalog. Redirects are handled explicitly so HTTPS cannot silently
//! downgrade to HTTP. Tests replace [`HttpClient`] with an in-memory fake; the public server is never a test fixture.

use crate::catalog::{parse_http_url, Catalog, MAX_CATALOG_BYTES};
use crate::error::{bail, Error, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;
use url::Url;

pub const MAX_DOWNLOAD_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const MAX_CATALOG_REDIRECTS: u32 = 5;
const MAX_DOWNLOAD_REDIRECTS: u32 = 6;

pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Box<dyn Read>,
}

pub trait HttpClient {
    fn get(&self, url: &str, accept: &str) -> Result<HttpResponse>;
}

pub struct UreqClient {
    agent: ureq::Agent,
}

impl UreqClient {
    pub fn new() -> Self {
        let agent = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_per_read(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self { agent }
    }
}

impl Default for UreqClient {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpClient for UreqClient {
    fn get(&self, url: &str, accept: &str) -> Result<HttpResponse> {
        let response = self
            .agent
            .get(url)
            .header("Accept", accept)
            .header("Accept-Encoding", "identity")
            .header("User-Agent", "AEmulator-Sunset-RomCatalog")
            .call()
            .map_err(|error| Error::new(format!("HTTP GET {url} failed: {error}")))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_lowercase(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
            .collect();
        Ok(HttpResponse {
            status,
            headers,
            body: Box::new(response.into_body().into_reader()),
        })
    }
}

pub fn fetch_catalog(client: &dyn HttpClient, url: &str) -> Result<Catalog> {
    let (_, response) = get_with_redirects(client, url, "application/json, text/plain", MAX_CATALOG_REDIRECTS)?;
    let bytes = read_limited(response.body, MAX_CATALOG_BYTES)?;
    Catalog::parse(&bytes)
}

fn get_with_redirects(client: &dyn HttpClient, url: &str, accept: &str, maximum: u32) -> Result<(Url, HttpResponse)> {
    let mut current = parse_http_url(url)?;
    for attempt in 0..=maximum {
        let response = client.get(current.as_str(), accept)?;
        match response.status {
            200 => return Ok((current, response)),
            301 | 302 | 303 | 307 | 308 => {
                if attempt == maximum {
                    return bail(format!("HTTP redirect limit ({maximum}) exceeded"));
                }
                let location = response
                    .headers
                    .get("location")
                    .ok_or_else(|| Error::new("HTTP redirect has no Location header"))?;
                let joined = current
                    .join(location)
                    .map_err(|error| Error::new(format!("invalid redirect URL: {error}")))?;
                let next = parse_http_url(joined.as_str())?;
                if current.scheme() == "https" && next.scheme() == "http" {
                    return bail("HTTPS redirect downgraded to HTTP");
                }
                current = next;
            }
            status => return bail(format!("HTTP GET {url} returned status {status}")),
        }
    }
    bail("HTTP redirect handling ended unexpectedly")
}

fn read_limited(mut reader: Box<dyn Read>, maximum: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(bytes);
        }
        if bytes.len() + count > maximum {
            return bail(format!("HTTP body exceeds the {maximum}-byte limit"));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRequest {
    pub url: String,
    pub file_name: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadProgress {
    pub done: u64,
    pub total: Option<u64>,
}

pub fn download_to_cache(
    client: &dyn HttpClient,
    request: &DownloadRequest,
    cache_dir: &Path,
    progress: &mut dyn FnMut(DownloadProgress),
) -> Result<DownloadedFile> {
    let expected_hash = request.sha256.as_deref().map(validate_sha256).transpose()?;
    let (final_url, response) = get_with_redirects(client, &request.url, "*/*", MAX_DOWNLOAD_REDIRECTS)?;
    let content_length = response
        .headers
        .get("content-length")
        .map(|value| value.parse::<u64>().map_err(|_| Error::new("invalid Content-Length header")))
        .transpose()?;
    if content_length.is_some_and(|length| length > MAX_DOWNLOAD_BYTES) {
        return bail(format!("download exceeds the {MAX_DOWNLOAD_BYTES}-byte limit"));
    }
    reject_page_response(&response, final_url.path())?;
    let name = match &request.file_name {
        Some(name) => sanitize_download_name(name),
        None => sanitize_download_name(final_url.path()),
    };
    std::fs::create_dir_all(cache_dir)?;
    let target = cache_dir.join(&name);
    let partial = cache_dir.join(format!("{name}.part"));
    let result = stream_to_partial(response, &partial, content_length, expected_hash.as_deref(), progress);
    match result {
        Ok((bytes, sha256)) => match std::fs::rename(&partial, &target) {
            Ok(()) => Ok(DownloadedFile {
                path: target,
                bytes,
                sha256,
            }),
            Err(error) => {
                let _ = std::fs::remove_file(&partial);
                Err(error.into())
            }
        },
        Err(error) => {
            let _ = std::fs::remove_file(&partial);
            Err(error)
        }
    }
}

fn stream_to_partial(
    response: HttpResponse,
    partial: &Path,
    content_length: Option<u64>,
    expected_hash: Option<&str>,
    progress: &mut dyn FnMut(DownloadProgress),
) -> Result<(u64, String)> {
    let mut output = std::fs::File::create(partial)?;
    let mut reader = response.body;
    let mut hasher = Sha256::new();
    let mut done = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        if done + count as u64 > MAX_DOWNLOAD_BYTES {
            return bail(format!("download exceeds the {MAX_DOWNLOAD_BYTES}-byte limit"));
        }
        output.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        done += count as u64;
        progress(DownloadProgress {
            done,
            total: content_length,
        });
    }
    output.sync_all()?;
    drop(output);
    if let Some(expected) = content_length {
        if expected != done {
            return bail(format!("download ended after {done} bytes; Content-Length was {expected}"));
        }
    }
    let sha256 = hex_digest(hasher.finalize().as_slice());
    if let Some(expected) = expected_hash {
        if expected != sha256 {
            return bail(format!("SHA-256 mismatch: downloaded {sha256}, expected {expected}"));
        }
    }
    Ok((done, sha256))
}

fn reject_page_response(response: &HttpResponse, url_path: &str) -> Result<()> {
    let attachment = response
        .headers
        .get("content-disposition")
        .is_some_and(|value| value.to_ascii_lowercase().contains("attachment"));
    if attachment {
        return Ok(());
    }
    if let Some(content_type) = response.headers.get("content-type") {
        let content_type = content_type.to_ascii_lowercase();
        if content_type.starts_with("text/") || content_type.contains("json") || content_type.contains("xml") {
            return bail("download returned an HTML/text page instead of firmware");
        }
    } else {
        let lower = url_path.to_ascii_lowercase();
        if [".html", ".htm", ".txt", ".json", ".xml"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
        {
            return bail("download URL looks like a page instead of firmware");
        }
    }
    Ok(())
}

fn validate_sha256(input: &str) -> Result<String> {
    let normalized = input.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return bail("SHA-256 must contain exactly 64 hexadecimal characters");
    }
    Ok(normalized)
}

fn hex_digest(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

/// Produces a basename only: separators and non-ASCII/punctuation become `_`, with a 120-character cap.
pub fn sanitize_download_name(input: &str) -> String {
    let basename = input.rsplit(['/', '\\']).next().unwrap_or(input);
    let mut name: String = basename
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-' | '%') {
                character
            } else {
                '_'
            }
        })
        .collect();
    while name.starts_with('.') {
        name.remove(0);
    }
    if name.len() > 120 {
        name.truncate(120);
    }
    if name.is_empty() || name == "." || name == ".." {
        "rom-download.bin".to_string()
    } else {
        name
    }
}
