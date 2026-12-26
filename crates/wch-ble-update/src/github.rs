//! GitHub's latest stable release, shared by the settings page and updater.
//! Only a validated asset can be downloaded. No URL is taken from local state.
use std::io::Read;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::{REPO, Status, parse_version};
use Status::VerificationFailed as Invalid;

#[cfg(test)]
mod tests;
mod winhttp;

const MAX_JSON: usize = 1024 * 1024;
const MAX_ZIP: usize = 128 * MAX_JSON;

#[derive(Debug)]
pub struct Asset {
    pub version: String,
    url: Url,
    size: usize,
    digest: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    state: String,
    browser_download_url: String,
    size: usize,
    digest: Option<String>,
}

pub fn latest(current: &str) -> Result<Option<Asset>, Status> {
    latest_with(current, winhttp::open)
}

pub fn download(asset: &Asset) -> Result<Vec<u8>, Status> {
    download_with(asset, winhttp::open)
}

fn latest_with<B: Read>(
    current: &str,
    open: impl FnMut(&Url) -> Result<Response<B>, Status>,
) -> Result<Option<Asset>, Status> {
    let url = Url::parse(&format!(
        "https://api.github.com/repos/{REPO}/releases/latest"
    ))
    .map_err(|_| Invalid)?;
    select(&fetch(url, None, open)?, current)
}

pub(crate) fn select(json: &[u8], current: &str) -> Result<Option<Asset>, Status> {
    let release: Release = serde_json::from_slice(json).map_err(|_| Invalid)?;
    if release.draft || release.prerelease {
        return Ok(None);
    }
    let tag = release.tag_name;
    let version = tag.strip_prefix('v').ok_or(Invalid)?;
    if parse_version(version).map_err(|_| Invalid)?
        <= parse_version(current).map_err(|_| Invalid)?
    {
        return Ok(None);
    }

    let name = format!("WCH-BLE-Analyzer-{tag}-windows-x64.zip");
    let url = format!("https://github.com/{REPO}/releases/download/{tag}/{name}");
    let mut matches = release.assets.into_iter().filter(|a| a.name == name);
    let asset = matches.next().ok_or(Invalid)?;
    let digest = asset.digest.ok_or(Invalid)?;
    let hash = digest.strip_prefix("sha256:").ok_or(Invalid)?;
    if matches.next().is_some()
        || asset.state != "uploaded"
        || asset.browser_download_url != url
        || !(1..=MAX_ZIP).contains(&asset.size)
        || hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(Invalid);
    }
    Ok(Some(Asset {
        version: version.to_owned(),
        url: Url::parse(&url).map_err(|_| Invalid)?,
        size: asset.size,
        digest,
    }))
}

fn download_with<B: Read>(
    asset: &Asset,
    open: impl FnMut(&Url) -> Result<Response<B>, Status>,
) -> Result<Vec<u8>, Status> {
    let bytes = fetch(asset.url.clone(), Some(asset.size), open)?;
    verify(asset, &bytes)?;
    Ok(bytes)
}

pub(crate) fn verify(asset: &Asset, bytes: &[u8]) -> Result<(), Status> {
    if bytes.len() != asset.size || digest(bytes) != asset.digest {
        return Err(Invalid);
    }
    Ok(())
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hash = String::from("sha256:");
    for byte in Sha256::digest(bytes) {
        write!(hash, "{byte:02x}").expect("writing to String");
    }
    hash
}

struct Response<B> {
    status: u16,
    location: Option<String>,
    rate_limited: bool,
    length: Option<u64>,
    body: B,
}

// Metadata must come from the fixed API endpoint itself. A package request
// starts at its exact release URL and can only redirect to GitHub's asset CDN.
fn fetch<B: Read>(
    mut url: Url,
    package_size: Option<usize>,
    mut open: impl FnMut(&Url) -> Result<Response<B>, Status>,
) -> Result<Vec<u8>, Status> {
    let failure = if package_size.is_some() {
        Status::DownloadFailed
    } else {
        Status::Failed
    };
    let limit = package_size.unwrap_or(MAX_JSON);
    for _ in 0..4 {
        let response = open(&url).map_err(|e| if e == Status::Failed { failure } else { e })?;
        match response.status {
            200 => {}
            429 => return Err(Status::RateLimited),
            403 if response.rate_limited => return Err(Status::RateLimited),
            403 if package_size.is_none() => {
                // GitHub's secondary limit can omit both rate limit headers.
                let mut message = String::new();
                if response
                    .body
                    .take(4096)
                    .read_to_string(&mut message)
                    .is_ok()
                    && message.to_ascii_lowercase().contains("rate limit")
                {
                    return Err(Status::RateLimited);
                }
                return Err(failure);
            }
            301 | 302 | 303 | 307 | 308 => {
                let to = response.location.ok_or(Invalid)?;
                url = url.join(&to).map_err(|_| Invalid)?;
                if package_size.is_none()
                    || url.scheme() != "https"
                    || url.port().is_some()
                    || !url.username().is_empty()
                    || url.password().is_some()
                    || url.fragment().is_some()
                    || !matches!(
                        url.host_str(),
                        Some(
                            "release-assets.githubusercontent.com"
                                | "objects.githubusercontent.com"
                        )
                    )
                {
                    return Err(Invalid);
                }
                continue;
            }
            _ => return Err(failure),
        }

        if response.length.is_some_and(|n| n > limit as u64) {
            return Err(Invalid);
        }
        let mut bytes = Vec::with_capacity(limit + 1);
        response
            .body
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| {
                if package_size.is_some() {
                    Status::DownloadFailed
                } else {
                    Status::Offline
                }
            })?;
        if bytes.len() > limit || response.length.is_some_and(|n| n != bytes.len() as u64) {
            return Err(Invalid);
        }
        return Ok(bytes);
    }
    Err(Invalid)
}
