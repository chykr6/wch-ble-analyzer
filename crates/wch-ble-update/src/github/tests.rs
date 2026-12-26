use super::*;
use serde_json::{Value, json};
use std::io::Cursor;

const ZIP: &[u8] = b"example archive";
const CDN: &str = "https://release-assets.githubusercontent.com/example?sig=a%2Fb";
const OLD: &str = "0.1.9";

fn release() -> Value {
    let name = "WCH-BLE-Analyzer-v0.1.10-windows-x64.zip";
    json!({
        "tag_name": "v0.1.10",
        "draft": false,
        "prerelease": false,
        "assets": [{
            "name": name,
            "state": "uploaded",
            "browser_download_url": format!("https://github.com/{REPO}/releases/download/v0.1.10/{name}"),
            "size": ZIP.len(),
            "digest": "sha256:83c77eec1c68348348d63623f03c711c3515e86e67e87f6e6a5921c33f7f5333",
        }]
    })
}

fn response(bytes: &[u8]) -> Response<Cursor<Vec<u8>>> {
    Response {
        status: 200,
        location: None,
        rate_limited: false,
        length: Some(bytes.len() as u64),
        body: Cursor::new(bytes.to_vec()),
    }
}

fn check(current: &str, release: &Value) -> Result<Option<Asset>, Status> {
    latest_with(current, |url| {
        assert_eq!(
            url.as_str(),
            format!("https://api.github.com/repos/{REPO}/releases/latest")
        );
        Ok(response(&serde_json::to_vec(release).unwrap()))
    })
}

#[test]
fn only_newer_stable_releases() {
    let asset = check(OLD, &release()).unwrap().unwrap();
    assert_eq!(asset.version, "0.1.10");
    for version in ["0.1.10", "0.2.0", "65534.0.0"] {
        assert!(check(version, &release()).unwrap().is_none());
    }
    for key in ["draft", "prerelease"] {
        let mut r = release();
        r[key] = json!(true);
        assert!(check(OLD, &r).unwrap().is_none());
        r[key] = Value::Null;
        assert_eq!(check(OLD, &r).unwrap_err(), Invalid);
    }
    for tag in ["v0.2.3-beta", "v0.02.3", "v80000.2.3", "0.2.3", "v1.2.3\n"] {
        let mut r = release();
        r["tag_name"] = json!(tag);
        assert_eq!(check(OLD, &r).unwrap_err(), Invalid);
    }
}

#[test]
fn require_one_uploaded_asset_with_exact_url_size_and_digest() {
    for (key, value) in [
        ("name", json!("other.zip")),
        ("state", json!("open")),
        (
            "browser_download_url",
            json!(format!(
                "{}?other",
                release()["assets"][0]["browser_download_url"]
                    .as_str()
                    .unwrap()
            )),
        ),
        ("size", json!(0)),
        ("size", json!(MAX_ZIP + 1)),
        ("digest", Value::Null),
        ("digest", json!("sha256:abc")),
        ("digest", json!(format!("sha256:{}", "A".repeat(64)))),
        ("digest", json!(format!("sha256:{}", "g".repeat(64)))),
    ] {
        let mut r = release();
        r["assets"][0][key] = value;
        assert_eq!(check(OLD, &r).unwrap_err(), Invalid);
    }
    let mut r = release();
    let duplicate = r["assets"][0].clone();
    r["assets"].as_array_mut().unwrap().push(duplicate);
    assert_eq!(check(OLD, &r).unwrap_err(), Invalid);
}

#[test]
fn offline_rate_limit_http_failure_and_invalid_metadata() {
    assert_eq!(
        latest_with::<&[u8]>(OLD, |_| Err(Status::Offline)).unwrap_err(),
        Status::Offline
    );
    for (status, rate_limited, expected) in [
        (429, false, Status::RateLimited),
        (403, true, Status::RateLimited),
        (403, false, Status::Failed),
        (502, false, Status::Failed),
        (200, false, Invalid),
    ] {
        let result = latest_with(OLD, |_| {
            Ok(Response {
                status,
                rate_limited,
                ..response(b"not JSON")
            })
        });
        assert_eq!(result.unwrap_err(), expected);
    }
    let secondary = latest_with(OLD, |_| {
        Ok(Response {
            status: 403,
            ..response(br#"{"message":"You have exceeded a secondary rate limit."}"#)
        })
    });
    assert_eq!(secondary.unwrap_err(), Status::RateLimited);
    let mut oversized_body = serde_json::to_vec(&release()).unwrap();
    oversized_body.resize(MAX_JSON + 1, b' ');
    let oversized = latest_with(OLD, |_| {
        Ok(Response {
            length: None,
            ..response(&oversized_body)
        })
    });
    assert_eq!(oversized.unwrap_err(), Invalid);
}

#[test]
fn interrupted_stream_never_returns_partial_data() {
    struct Interrupted;
    impl Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }
    let interrupted = |_: &Url| {
        Ok(Response {
            status: 200,
            location: None,
            length: None,
            rate_limited: false,
            body: ZIP.chain(Interrupted),
        })
    };
    let asset = check(OLD, &release()).unwrap().unwrap();
    assert_eq!(latest_with(OLD, interrupted).unwrap_err(), Status::Offline);
    assert_eq!(
        download_with(&asset, interrupted).unwrap_err(),
        Status::DownloadFailed
    );
}

#[test]
fn verify_final_size_and_digest_even_without_content_length() {
    let asset = check(OLD, &release()).unwrap().unwrap();
    let get = |bytes: &[u8]| {
        download_with(&asset, |_| {
            Ok(Response {
                length: None,
                ..response(bytes)
            })
        })
    };
    assert_eq!(get(ZIP).unwrap(), ZIP);
    let mut corrupt = ZIP.to_vec();
    corrupt[0] ^= 1;
    for data in [&corrupt[..], &ZIP[1..], b"oversized archive"] {
        assert_eq!(get(data).unwrap_err(), Invalid);
    }
    for length in [0, u64::MAX] {
        let result = download_with(&asset, |_| {
            Ok(Response {
                length: Some(length),
                ..response(ZIP)
            })
        });
        assert_eq!(result.unwrap_err(), Invalid);
    }
    let result = download_with(&asset, |_| {
        Ok(Response {
            status: 503,
            ..response(ZIP)
        })
    });
    assert_eq!(result.unwrap_err(), Status::DownloadFailed);
}

fn redirect(to: &str) -> Response<Cursor<Vec<u8>>> {
    Response {
        status: 302,
        location: Some(to.to_owned()),
        ..response(&[])
    }
}

#[test]
fn validate_every_redirect_before_sending() {
    let asset = check(OLD, &release()).unwrap().unwrap();
    let bytes = download_with(&asset, |url| {
        if *url == asset.url {
            Ok(redirect(CDN))
        } else {
            assert_eq!(url.as_str(), CDN);
            Ok(response(ZIP))
        }
    });
    assert_eq!(bytes.unwrap(), ZIP);
    assert_eq!(
        latest_with(OLD, |_| Ok(redirect(CDN))).unwrap_err(),
        Invalid
    );
    for to in [
        "http://objects.githubusercontent.com/file",
        "https://objects.githubusercontent.com:444/file",
        "https://user:pass@objects.githubusercontent.com/file",
        "https://objects.githubusercontent.com.example.test/file",
        "//example.test/file",
        "file:///file",
    ] {
        let result = download_with(&asset, |url| {
            assert_eq!(url, &asset.url);
            Ok(redirect(to))
        });
        assert_eq!(result.unwrap_err(), Invalid);
    }
    let mut requests = 0;
    let result = download_with(&asset, |_| {
        requests += 1;
        Ok(redirect(CDN))
    });
    assert_eq!((requests, result.unwrap_err()), (4, Invalid));
}

#[test]
#[ignore = "contacts GitHub and downloads the latest public ZIP into memory"]
fn live_latest_download() {
    let asset = latest("0.0.0").unwrap().expect("published stable version");
    let bytes = download(&asset).unwrap();
    println!("v{} {} bytes {}", asset.version, bytes.len(), asset.digest);
}
