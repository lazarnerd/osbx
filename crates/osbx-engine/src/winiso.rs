//! Downloads for Windows base images: official Windows installer ISOs and `virtio-win.iso`.
//!
//! Every built-in source pins its URL, size and SHA-256. Files land in `$OSBX_HOME/iso-cache`,
//! named by their hash, and only after that hash was verified. Interrupted downloads resume.

use crate::state::home;
use crate::sys;
use crate::windows::WindowsProfile;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Attempts in a row that may fail without any new byte before a download gives up.
const MAX_STALLS: u32 = 8;

/// A fixed URL and what it must serve.
struct Pin {
    url: &'static str,
    size: u64,
    sha256: &'static str,
}

/// A downloadable file osbx knows about.
pub struct Source {
    /// Name used on the command line.
    pub id: &'static str,
    /// What it is.
    pub title: &'static str,
    /// Where it is; `None` for the newest Windows 11, which Microsoft's page is asked for.
    pin: Option<Pin>,
    /// `build-base` profile and image index; `None` for virtio-win.
    pub install: Option<(WindowsProfile, Option<u32>)>,
    /// Microsoft's published install key for the default image. It selects the edition during
    /// setup; it is not a license and does not activate Windows.
    pub setup_key: Option<&'static str>,
    /// Days an evaluation edition runs.
    pub eval_days: Option<u32>,
    /// Page with the terms the user accepts; `None` when there are none to accept.
    terms: Option<&'static str>,
}

impl Source {
    /// License terms URL, if acceptance is required before downloading.
    pub fn terms_url(&self) -> Option<&'static str> {
        self.terms
    }
}

/// Everything `osbx windows fetch` can download.
pub const SOURCES: &[Source] = &[
    Source {
        id: "win11",
        title: "Windows 11 25H2 Pro, en-US (no time limit; unactivated without a license)",
        pin: Some(Pin {
            url: "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26200.6584.250915-1905.25h2_ge_release_svc_refresh_CLIENT_CONSUMER_x64FRE_en-us.iso",
            size: 7_736_125_440,
            sha256: "d141f6030fed50f75e2b03e1eb2e53646c4b21e5386047cb860af5223f102a32",
        }),
        install: Some((WindowsProfile::Win11, Some(6))),
        setup_key: Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T"),
        eval_days: None,
        terms: Some("https://www.microsoft.com/useterms"),
    },
    Source {
        id: "win11-latest",
        title: "Windows 11 Pro, newest build, en-US (no time limit; Microsoft may refuse the request)",
        pin: None,
        install: Some((WindowsProfile::Win11, Some(6))),
        setup_key: Some("VK7JG-NPHTM-C97JM-9MPGT-3V66T"),
        eval_days: None,
        terms: Some("https://www.microsoft.com/useterms"),
    },
    Source {
        id: "win11-enterprise",
        title: "Windows 11 Enterprise 25H2 evaluation, en-US (stops working after 90 days)",
        pin: Some(Pin {
            url: "https://software-static.download.prss.microsoft.com/dbazure/888969d5-f34g-4e03-ac9d-1f9786c66749/26200.6584.250915-1905.25h2_ge_release_svc_refresh_CLIENTENTERPRISEEVAL_OEMRET_x64FRE_en-us.iso",
            size: 7_092_807_680,
            sha256: "a61adeab895ef5a4db436e0a7011c92a2ff17bb0357f58b13bbc4062e535e7b9",
        }),
        install: Some((WindowsProfile::Win11, Some(1))),
        setup_key: None,
        eval_days: Some(90),
        terms: Some("https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise"),
    },
    Source {
        id: "server-2025",
        title: "Windows Server 2025 evaluation, en-US (stops working after 180 days)",
        pin: Some(Pin {
            url: "https://software-static.download.prss.microsoft.com/dbazure/998969d5-f34g-4e03-ac9d-1f9786c66749/26100.32230.260111-0550.lt_release_svc_refresh_SERVER_EVAL_x64FRE_en-us.iso",
            size: 8_152_356_864,
            sha256: "7b052573ba7894c9924e3e87ba732ccd354d18cb75a883efa9b900ea125bfd51",
        }),
        install: Some((WindowsProfile::Core, None)),
        setup_key: None,
        eval_days: Some(180),
        terms: Some("https://www.microsoft.com/en-us/evalcenter/evaluate-windows-server-2025"),
    },
    Source {
        id: "virtio-win",
        title: "virtio-win drivers 0.1.302",
        pin: Some(Pin {
            url: "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/archive-virtio/virtio-win-0.1.302-1/virtio-win-0.1.302.iso",
            size: 877_373_440,
            sha256: "303f7ae40dad495d6ae474fdc571df58958a4dbc5c37a522d80f9a203867949d",
        }),
        install: None,
        setup_key: None,
        eval_days: None,
        terms: None,
    },
];

/// Look up a source by its id.
pub fn source(id: &str) -> io::Result<&'static Source> {
    SOURCES.iter().find(|s| s.id == id).ok_or_else(|| {
        let ids: Vec<&str> = SOURCES.iter().map(|s| s.id).collect();
        io::Error::other(format!(
            "unknown source {id:?} (available: {})",
            ids.join(", ")
        ))
    })
}

fn cache_dir() -> PathBuf {
    home().join("iso-cache")
}

fn cached(sha256: &str, size: Option<u64>) -> Option<PathBuf> {
    let p = cache_dir().join(format!("{sha256}.iso"));
    let len = std::fs::metadata(&p).ok()?.len();
    size.is_none_or(|s| s == len).then_some(p)
}

/// `osbx windows sources`.
pub fn list() -> io::Result<()> {
    println!(
        "{:<18} {:>8}  {:<9} DESCRIPTION",
        "SOURCE", "SIZE", "CACHED"
    );
    for s in SOURCES {
        let (size, state) = match &s.pin {
            None => ("-".into(), "-"),
            Some(p) if cached(p.sha256, Some(p.size)).is_some() => (gb(p.size), "yes"),
            Some(p) if part_path(p.sha256).exists() => (gb(p.size), "partial"),
            Some(p) => (gb(p.size), "no"),
        };
        println!("{:<18} {size:>8}  {state:<9} {}", s.id, s.title);
    }
    Ok(())
}

fn accept_terms(s: &Source, accepted: bool) -> io::Result<()> {
    let Some(terms) = s.terms else { return Ok(()) };
    eprintln!("{}: Microsoft's license terms apply: {terms}", s.title);
    if accepted {
        return Ok(());
    }
    if !sys::is_tty(0) {
        return Err(io::Error::other(
            "pass --accept-eula to confirm that you accept these terms",
        ));
    }
    eprint!("Do you accept them? [y/N] ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(io::Error::other(
            "terms not accepted; nothing was downloaded",
        ))
    }
}

/// Path of `s` in the cache, downloading it first if needed.
pub fn fetch(s: &Source, accept_eula: bool) -> io::Result<PathBuf> {
    let Some(pin) = &s.pin else {
        return fetch_latest(s, accept_eula);
    };
    if let Some(p) = cached(pin.sha256, Some(pin.size)) {
        return Ok(p);
    }
    accept_terms(s, accept_eula)?;
    download(&Job {
        url: pin.url,
        sha256: Some(pin.sha256),
        size: Some(pin.size),
        dir: &cache_dir(),
        https_only: true,
        retry_delay: Duration::from_secs(3),
    })
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("{}: {e}\nIf the file was replaced or removed upstream, update osbx or download it yourself and pass its path.", s.id),
        )
    })
}

fn fetch_latest(s: &Source, accept_eula: bool) -> io::Result<PathBuf> {
    let offer = crate::mslink::offer()?;
    if let Some(p) = cached(&offer.sha256, None) {
        return Ok(p);
    }
    accept_terms(s, accept_eula)?;
    let url = offer.link()?;
    download(&Job {
        url: &url,
        sha256: Some(&offer.sha256),
        size: None,
        dir: &cache_dir(),
        https_only: true,
        retry_delay: Duration::from_secs(3),
    })
}

/// Download a user-given URL. Without `sha256` the computed hash is printed.
pub fn fetch_url(url: &str, sha256: Option<&str>) -> io::Result<PathBuf> {
    if !url.starts_with("https://") {
        return Err(io::Error::other("--iso-url must be an https:// URL"));
    }
    let sha256 = sha256.map(str::to_ascii_lowercase);
    if let Some(h) = &sha256 {
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(io::Error::other("--iso-sha256 must be 64 hex digits"));
        }
        if let Some(p) = cached(h, None) {
            return Ok(p);
        }
    }
    download(&Job {
        url,
        sha256: sha256.as_deref(),
        size: None,
        dir: &cache_dir(),
        https_only: true,
        retry_delay: Duration::from_secs(3),
    })
}

fn gb(n: u64) -> String {
    format!("{:.2} GB", n as f64 / 1e9)
}

fn part_path(key: &str) -> PathBuf {
    cache_dir().join(format!("{key}.part"))
}

struct Job<'a> {
    url: &'a str,
    sha256: Option<&'a str>,
    size: Option<u64>,
    dir: &'a Path,
    https_only: bool,
    retry_delay: Duration,
}

/// An error that retrying cannot fix.
fn fatal(m: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m)
}

/// HTTP settings shared by everything here.
pub(crate) fn http(https_only: bool) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(https_only)
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .proxy(ureq::Proxy::try_from_env())
        .user_agent("osbx")
        .timeout_connect(Some(Duration::from_secs(30)))
}

fn download(j: &Job) -> io::Result<PathBuf> {
    std::fs::create_dir_all(j.dir)?;
    let key = match j.sha256 {
        Some(h) => h.to_owned(),
        None => format!("url-{}", hex(&Sha256::digest(j.url.as_bytes()))),
    };
    let part = j.dir.join(format!("{key}.part"));
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&part)?;
    if f.try_lock().is_err() {
        return Err(io::Error::other(format!(
            "another osbx is already downloading this file ({})",
            part.display()
        )));
    }
    // another process may have finished it between the cache check and the lock
    if let Some(h) = j.sha256 {
        let p = j.dir.join(format!("{h}.iso"));
        if p.exists() && f.metadata()?.len() == 0 {
            drop(f);
            let _ = std::fs::remove_file(&part);
            return Ok(p);
        }
    }

    let agent: ureq::Agent = http(j.https_only)
        .timeout_recv_response(Some(Duration::from_secs(60)))
        .build()
        .into();
    // a query can hold an access token
    eprintln!("downloading {}", j.url.split('?').next().unwrap_or(j.url));
    let mut stalls = 0;
    let mut last = f.metadata()?.len();
    let mut progress = Progress::new(last);
    loop {
        match transfer(j, &agent, &mut f, &mut progress) {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::InvalidData => return Err(e),
            Err(e) => {
                let now = f.metadata()?.len();
                stalls = if now > last { 0 } else { stalls + 1 };
                last = now;
                if stalls >= MAX_STALLS {
                    return Err(io::Error::new(
                        e.kind(),
                        format!("{e} (run the command again to resume at {})", gb(now)),
                    ));
                }
                eprintln!("  {e}; retrying");
                std::thread::sleep(j.retry_delay * (stalls + 1));
            }
        }
    }
    f.sync_all()?;
    eprintln!("  verifying ...");
    let got = hash(&mut f)?;
    if let Some(want) = j.sha256
        && got != want
    {
        drop(f);
        let _ = std::fs::remove_file(&part);
        return Err(fatal(format!(
            "SHA-256 mismatch: expected {want}, got {got}; the download was deleted"
        )));
    }
    if j.sha256.is_none() {
        eprintln!("  warning: not verified; SHA-256 is {got} (pass it as --iso-sha256 to pin it)");
    }
    let dst = j.dir.join(format!("{got}.iso"));
    // Windows cannot rename a locked open file
    drop(f);
    std::fs::rename(&part, &dst)?;
    eprintln!("  saved {}", dst.display());
    Ok(dst)
}

/// One request: continue `f` from its current length to the end of the file.
fn transfer(j: &Job, agent: &ureq::Agent, f: &mut File, progress: &mut Progress) -> io::Result<()> {
    let have = f.metadata()?.len();
    if let Some(size) = j.size {
        if have == size {
            return Ok(());
        }
        if have > size {
            f.set_len(0)?;
            return Err(io::Error::other("partial file too long, starting over"));
        }
    }
    let mut req = agent.get(j.url).header("Accept-Encoding", "identity");
    if have > 0 {
        req = req.header("Range", format!("bytes={have}-"));
    }
    let mut resp = req.call().map_err(io::Error::other)?;
    let status = resp.status().as_u16();
    let header = |n: &str| {
        resp.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    let length = header("content-length").and_then(|v| v.parse::<u64>().ok());
    let (start, total) = match status {
        200 => (0, length),
        206 => {
            // "bytes 100-199/200"
            let range = header("content-range").unwrap_or_default();
            let parsed = range
                .strip_prefix("bytes ")
                .and_then(|r| r.split_once('/'))
                .and_then(|(span, total)| {
                    let start = span.split_once('-')?.0.parse::<u64>().ok()?;
                    Some((start, total.parse::<u64>().ok()))
                });
            match parsed {
                Some((s, t)) if s == have => (s, t),
                _ => {
                    f.set_len(0)?;
                    return Err(io::Error::other(format!(
                        "server answered with range {range:?}, starting over"
                    )));
                }
            }
        }
        // nothing left to send: complete if we know no better
        416 if j.size.is_none() && have > 0 => return Ok(()),
        416 => {
            f.set_len(0)?;
            return Err(io::Error::other("server refused to resume, starting over"));
        }
        408 | 429 | 500..=599 => return Err(io::Error::other(format!("HTTP {status}"))),
        _ => return Err(fatal(format!("HTTP {status} from {}", j.url))),
    };
    if let (Some(want), Some(total)) = (j.size, total)
        && want != total
    {
        return Err(fatal(format!(
            "the server's file is {total} bytes, expected {want}: it was replaced upstream"
        )));
    }
    let total = j.size.or(total);
    if let Some(t) = total {
        let need = t.saturating_sub(start) + (1 << 30);
        if let Some(free) = sys::free_space(j.dir)
            && free < need
        {
            return Err(fatal(format!(
                "not enough disk space in {}: {} needed, {} free",
                j.dir.display(),
                gb(need),
                gb(free)
            )));
        }
    }
    if start == 0 {
        f.set_len(0)?;
    }
    f.seek(SeekFrom::Start(start))?;
    let mut at = start;
    let mut body = resp.body_mut().as_reader();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = body.read(&mut buf)?;
        if n == 0 {
            break;
        }
        at += n as u64;
        if total.is_some_and(|t| at > t) {
            f.set_len(0)?;
            return Err(io::Error::other("server sent too much, starting over"));
        }
        f.write_all(&buf[..n])?;
        progress.update(at, total);
    }
    progress.finish(at, total);
    match total {
        Some(t) if at < t => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("connection closed at {} of {}", gb(at), gb(t)),
        )),
        _ => Ok(()),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(f: &mut File) -> io::Result<String> {
    f.seek(SeekFrom::Start(0))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(hex(&h.finalize()));
        }
        h.update(&buf[..n]);
    }
}

struct Progress {
    tty: bool,
    begin: u64,
    started: Instant,
    shown: Instant,
    every: Duration,
}

impl Progress {
    fn new(begin: u64) -> Self {
        let tty = sys::is_tty(2);
        Self {
            tty,
            begin,
            started: Instant::now(),
            shown: Instant::now(),
            every: if tty {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(30)
            },
        }
    }

    fn update(&mut self, at: u64, total: Option<u64>) {
        if self.shown.elapsed() < self.every {
            return;
        }
        self.shown = Instant::now();
        let rate = at.saturating_sub(self.begin) as f64 / self.started.elapsed().as_secs_f64();
        let of = total.map_or(String::new(), |t| {
            format!(" of {} ({}%)", gb(t), at * 100 / t.max(1))
        });
        let line = format!("  {}{of}, {:.1} MB/s", gb(at), rate / 1e6);
        if self.tty {
            eprint!("\r{line}        ");
            let _ = io::stderr().flush();
        } else {
            eprintln!("{line}");
        }
    }

    fn finish(&mut self, at: u64, total: Option<u64>) {
        if self.tty {
            self.shown = self.started;
            self.every = Duration::ZERO;
            self.update(at, total);
            self.every = Duration::from_millis(500);
            eprintln!();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// How the test server treats one request.
    #[derive(Clone, Copy)]
    enum Mode {
        /// Honor ranges and send everything.
        Full,
        /// Honor ranges but hang up after this many body bytes.
        Cut(usize),
        /// Ignore ranges.
        NoRange,
        /// This status, no body.
        Status(u16),
    }

    struct Server {
        url: String,
        ranges: Arc<Mutex<Vec<Option<u64>>>>,
    }

    fn serve(data: Vec<u8>, modes: Vec<Mode>) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/f.iso", l.local_addr().unwrap());
        let ranges = Arc::new(Mutex::new(Vec::new()));
        let seen = ranges.clone();
        std::thread::spawn(move || {
            let n = AtomicUsize::new(0);
            for c in l.incoming() {
                let Ok(mut c) = c else { return };
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") && c.read(&mut b).unwrap_or(0) == 1 {
                    req.push(b[0]);
                }
                let req = String::from_utf8_lossy(&req).to_lowercase();
                let from = req
                    .split("range: bytes=")
                    .nth(1)
                    .and_then(|r| r.split('-').next()?.parse::<u64>().ok());
                seen.lock().unwrap().push(from);
                let i = n.fetch_add(1, Ordering::SeqCst).min(modes.len() - 1);
                let start = from.unwrap_or(0) as usize;
                let total = data.len();
                let (head, body) = match modes[i] {
                    Mode::Status(s) => (
                        format!("HTTP/1.1 {s} X\r\nContent-Length: 0\r\n"),
                        &data[..0],
                    ),
                    Mode::NoRange => (
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n"),
                        &data[..],
                    ),
                    m => {
                        let rest = &data[start.min(total)..];
                        let head = if from.is_some() {
                            format!(
                                "HTTP/1.1 206 P\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{}/{total}\r\n",
                                rest.len(),
                                total - 1
                            )
                        } else {
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n")
                        };
                        let n = match m {
                            Mode::Cut(n) => n.min(rest.len()),
                            _ => rest.len(),
                        };
                        (head, &rest[..n])
                    }
                };
                let _ = c.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes());
                let _ = c.write_all(body);
            }
        });
        Server { url, ranges }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn dir(tag: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("osbx-iso-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        Dir(p)
    }

    fn data() -> (Vec<u8>, String) {
        let d: Vec<u8> = (0..300_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let h = hex(&Sha256::digest(&d));
        (d, h)
    }

    fn get(s: &Server, d: &Dir, sha: Option<&str>, size: Option<u64>) -> io::Result<PathBuf> {
        download(&Job {
            url: &s.url,
            sha256: sha,
            size,
            dir: &d.0,
            https_only: false,
            retry_delay: Duration::ZERO,
        })
    }

    #[test]
    fn downloads_and_names_by_hash() {
        let (data, sha) = data();
        let (s, d) = (serve(data.clone(), vec![Mode::Full]), dir("plain"));
        let p = get(&s, &d, Some(&sha), Some(data.len() as u64)).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), data);
        assert_eq!(
            p.file_name().unwrap().to_str().unwrap(),
            format!("{sha}.iso")
        );
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 1, "no .part left");
    }

    #[test]
    fn resumes_after_dropped_connections() {
        let (data, sha) = data();
        let s = serve(
            data.clone(),
            vec![
                Mode::Cut(100_000),
                Mode::Status(503),
                Mode::Cut(50_000),
                Mode::Full,
            ],
        );
        let d = dir("resume");
        let p = get(&s, &d, Some(&sha), None).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), data);
        assert_eq!(
            *s.ranges.lock().unwrap(),
            [None, Some(100_000), Some(100_000), Some(150_000)]
        );
    }

    #[test]
    fn continues_a_partial_file_from_an_earlier_run() {
        let (data, sha) = data();
        let (s, d) = (serve(data.clone(), vec![Mode::Full]), dir("later"));
        std::fs::create_dir_all(&d.0).unwrap();
        std::fs::write(d.0.join(format!("{sha}.part")), &data[..1234]).unwrap();
        let p = get(&s, &d, Some(&sha), Some(data.len() as u64)).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), data);
        assert_eq!(*s.ranges.lock().unwrap(), [Some(1234)]);
    }

    #[test]
    fn starts_over_when_the_server_ignores_ranges() {
        let (data, sha) = data();
        let s = serve(data.clone(), vec![Mode::Cut(9_000), Mode::NoRange]);
        let d = dir("norange");
        let p = get(&s, &d, Some(&sha), None).unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), data);
    }

    #[test]
    fn a_wrong_hash_is_refused_and_deleted() {
        let (data, _) = data();
        let (s, d) = (serve(data, vec![Mode::Full]), dir("hash"));
        let e = get(&s, &d, Some(&"0".repeat(64)), None).unwrap_err();
        assert!(e.to_string().contains("SHA-256 mismatch"), "{e}");
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0);
    }

    #[test]
    fn a_replaced_file_fails_before_downloading() {
        let (data, sha) = data();
        let (s, d) = (serve(data, vec![Mode::Full]), dir("size"));
        let e = get(&s, &d, Some(&sha), Some(5)).unwrap_err();
        assert!(e.to_string().contains("replaced upstream"), "{e}");
    }

    #[test]
    fn missing_files_fail_at_once_and_dead_servers_give_up() {
        let (data, sha) = data();
        let (s, d) = (serve(data.clone(), vec![Mode::Status(404)]), dir("404"));
        assert!(get(&s, &d, Some(&sha), None).is_err());
        assert_eq!(s.ranges.lock().unwrap().len(), 1);
        let (s, d) = (serve(data, vec![Mode::Status(503)]), dir("503"));
        assert!(get(&s, &d, Some(&sha), None).is_err());
        assert_eq!(s.ranges.lock().unwrap().len(), MAX_STALLS as usize);
    }

    #[test]
    fn a_second_download_of_the_same_file_is_refused() {
        let (data, sha) = data();
        let (s, d) = (serve(data, vec![Mode::Full]), dir("lock"));
        std::fs::create_dir_all(&d.0).unwrap();
        let f = File::create(d.0.join(format!("{sha}.part"))).unwrap();
        f.lock().unwrap();
        let e = get(&s, &d, Some(&sha), None).unwrap_err();
        assert!(e.to_string().contains("already downloading"), "{e}");
    }

    #[test]
    fn built_in_sources_are_well_formed() {
        for s in SOURCES {
            if let Some(p) = &s.pin {
                assert!(p.url.starts_with("https://"), "{}", s.id);
                assert_eq!(p.sha256.len(), 64, "{}", s.id);
            }
            assert_eq!(s.install.is_some(), s.terms.is_some(), "{}", s.id);
        }
        assert!(source("win11").is_ok() && source("nope").is_err());
        assert!(fetch_url("http://example.com/x.iso", None).is_err());
        assert!(fetch_url("https://example.com/x.iso", Some("../../x")).is_err());
    }
}
