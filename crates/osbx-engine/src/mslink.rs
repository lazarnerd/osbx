//! The newest Windows 11 ISO from Microsoft's download page.
//!
//! The page hands out links that work for a day, after its script has registered a session. The
//! page also lists the SHA-256 of every ISO, which the download is verified against. Microsoft may
//! refuse a request (by address, or after too many); that is reported, not worked around.

use std::hash::{BuildHasher, Hasher};
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const PAGE: &str = "https://www.microsoft.com/en-us/software-download/windows11";
const API: &str = "https://www.microsoft.com/software-download-connector/api";
const CHECK: &str = "https://ov-df.microsoft.com";
const INSTANCE: &str = "560dc9f3-1aa5-4a2f-b63c-9e18f8d0e175";
const PROFILE: &str = "606624d44113";
const LANGUAGE: &str = "English";

/// What the download page currently offers.
pub struct Offer {
    product: String,
    /// SHA-256 of the English ISO.
    pub sha256: String,
}

/// Read the download page.
pub fn offer() -> io::Result<Offer> {
    parse_page(&get(PAGE)?).ok_or_else(|| changed("the download page"))
}

impl Offer {
    /// Ask for a link to the ISO.
    pub fn link(&self) -> io::Result<String> {
        let session = session_id();
        get(&format!(
            "https://vlscppe.microsoft.com/tags?org_id=y6jn8c31&session_id={session}"
        ))?;
        let js = get(&format!(
            "{CHECK}/mdt.js?instanceId={INSTANCE}&PageId=si&session_id={session}"
        ))?;
        let (w, ticks) = parse_check(&js).ok_or_else(|| changed("the session check"))?;
        std::thread::sleep(Duration::from_millis(200));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        get(&format!(
            "{CHECK}/?session_id={session}&CustomerId={INSTANCE}&PageId=si&w={w}&mdt={now}&rticks={ticks}"
        ))?;
        let skus = get(&format!(
            "{API}/getskuinformationbyproductedition?profile={PROFILE}&ProductEditionId={}&SKU=undefined&friendlyFileName=undefined&Locale=en-US&sessionID={session}",
            self.product
        ))?;
        let sku = parse_sku(&skus)?;
        let links = get(&format!(
            "{API}/GetProductDownloadLinksBySku?profile={PROFILE}&ProductEditionId=undefined&SKU={sku}&friendlyFileName=undefined&Locale=en-US&sessionID={session}"
        ))?;
        parse_link(&links)
    }
}

fn get(url: &str) -> io::Result<String> {
    let agent: ureq::Agent = crate::winiso::http(true)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_recv_response(Some(Duration::from_secs(30)))
        .timeout_recv_body(Some(Duration::from_secs(30)))
        .build()
        .into();
    let host = url.split('/').nth(2).unwrap_or(url);
    let fail = |e: String| io::Error::other(format!("{host}: {e}"));
    // the session check's host often needs a second try to connect
    let mut tries = 1;
    let mut r = loop {
        match agent.get(url).header("Referer", PAGE).call() {
            Ok(r) => break r,
            Err(ureq::Error::Timeout(_) | ureq::Error::ConnectionFailed) if tries < 4 => tries += 1,
            Err(e) => return Err(fail(e.to_string())),
        }
    };
    if !r.status().is_success() {
        return Err(fail(format!("HTTP {}", r.status().as_u16())));
    }
    r.body_mut()
        .with_config()
        .limit(4 << 20)
        .lossy_utf8(true)
        .read_to_string()
        .map_err(|e| fail(e.to_string()))
}

fn changed(what: &str) -> io::Error {
    io::Error::other(format!("Microsoft changed {what}; osbx cannot read it"))
}

/// A random UUID (version 4).
fn session_id() -> String {
    let r = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let (a, b) = (r(), r());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a >> 32,
        (a >> 16) & 0xffff,
        a & 0xfff,
        0x8000 | ((b >> 48) & 0x3fff),
        b & 0xffff_ffff_ffff
    )
}

fn parse_page(html: &str) -> Option<Offer> {
    // <option value="3813">Windows 11 (multi-edition ISO for x64 devices)
    let product = html.split("<option").skip(1).find_map(|o| {
        let (tag, text) = o.split_once('>')?;
        let id = tag.split_once("value=\"")?.1.split('"').next()?;
        (text.trim_start().starts_with("Windows 11")
            && !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit()))
        .then(|| id.to_owned())
    })?;
    // <td>English 64-bit</td><td>BD43...</td>
    let cell = format!("<td>{LANGUAGE} 64-bit</td>");
    let sha256 = html
        .split_once(&cell)?
        .1
        .trim_start()
        .strip_prefix("<td>")?
        .trim_start()
        .get(..64)?
        .to_ascii_lowercase();
    sha256
        .bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then_some(Offer { product, sha256 })
}

/// The token and tick count the page's script sends back.
fn parse_check(js: &str) -> Option<(String, String)> {
    let take = |s: &str, ok: fn(&char) -> bool| s.chars().take_while(ok).collect::<String>();
    let at = js.find("?w=").or_else(|| js.find("&w="))? + 3;
    let w = take(&js[at..], char::is_ascii_hexdigit);
    let t = js.split_once("rticks=\"")?.1;
    let ticks = take(t.strip_prefix('+').unwrap_or(t), char::is_ascii_digit);
    (!w.is_empty() && !ticks.is_empty()).then_some((w, ticks))
}

/// The API's answer, or its own error message.
fn answer(json: &str) -> io::Result<serde_json::Value> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|_| changed("the download service"))?;
    match v["Errors"][0]["Value"].as_str() {
        Some(e) => Err(io::Error::other(format!(
            "Microsoft refused the download: {e}\nTry again later, use --source win11, or download the ISO in a browser from {PAGE} and pass --iso."
        ))),
        None => Ok(v),
    }
}

fn parse_sku(json: &str) -> io::Result<String> {
    let v = answer(json)?;
    v["Skus"]
        .as_array()
        .and_then(|s| s.iter().find(|s| s["Language"] == LANGUAGE)?["Id"].as_str())
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        .map(str::to_owned)
        .ok_or_else(|| changed("the language list"))
}

fn parse_link(json: &str) -> io::Result<String> {
    let v = answer(json)?;
    v["ProductDownloadOptions"]
        .as_array()
        .and_then(|o| o.iter().find(|o| o["DownloadType"] == 1)?["Uri"].as_str())
        .filter(|u| {
            u.strip_prefix("https://")
                .and_then(|u| u.split('/').next())
                .is_some_and(|h| h.ends_with(".microsoft.com"))
        })
        .map(str::to_owned)
        .ok_or_else(|| changed("the download links"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_page() {
        let h = "AB".repeat(32);
        let page = format!(
            "<option value=\"\">Select</option><option value=\"3813\">Windows 11 (multi-edition ISO for x64 devices)\n</option>\
             <td>English International 64-bit</td><td>{}</td><td>English 64-bit</td><td>{h}</td>",
            "CD".repeat(32)
        );
        let o = parse_page(&page).unwrap();
        assert_eq!((o.product.as_str(), o.sha256), ("3813", "ab".repeat(32)));
        assert!(parse_page(&page.replace(&h, "none")).is_none());
        assert!(parse_page("<html></html>").is_none());
    }

    #[test]
    fn reads_the_check_and_session_ids() {
        let js = "x=\"https://h/?session_id=1&w=8DE1F0&mdt=\"+t+\"&rticks=\"+12345;";
        assert_eq!(parse_check(js), Some(("8DE1F0".into(), "12345".into())));
        assert_eq!(parse_check("nothing"), None);
        let (a, b) = (session_id(), session_id());
        assert_eq!(a.len(), 36);
        assert_ne!(a, b);
    }

    #[test]
    fn reads_links_and_reports_refusals() {
        let skus = r#"{"Skus":[{"Id":"1","Language":"English International"},{"Id":"20046","Language":"English"}]}"#;
        assert_eq!(parse_sku(skus).unwrap(), "20046");
        let link = |u: &str| {
            format!(
                r#"{{"ProductDownloadOptions":[{{"Uri":"{u}","DownloadType":1}}],"ValidationContainer":{{"Errors":[]}}}}"#
            )
        };
        let ms = "https://software.download.prss.microsoft.com/a.iso?t=1";
        assert_eq!(parse_link(&link(ms)).unwrap(), ms);
        assert!(parse_link(&link("https://microsoft.com.example.org/a.iso")).is_err());
        assert!(parse_link(&link("http://x.microsoft.com/a.iso")).is_err());
        let refused = r#"{"Errors":[{"Key":"ErrorSettings.SentinelReject","Value":"Sentinel marked this request as rejected.","Type":8}]}"#;
        let e = parse_link(refused).unwrap_err().to_string();
        assert!(e.contains("Sentinel") && e.contains("--iso"), "{e}");
    }
}
