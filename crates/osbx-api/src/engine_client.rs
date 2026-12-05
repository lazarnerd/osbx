//! Typed client for the `osbxd` Engine API (HTTP/1.1 JSON + NDJSON streaming + `Upgrade: osbx-proto`).

use crate::http::{read_frame_async, send_json, send_ndjson, upgrade_proto, write_frame_async};
use crate::tls::build_client_config;
use crate::transport::{ClientConfig, Endpoint};
use crate::types::{
    AddPolicyRulesReq, ApprovePolicyReq, CreateSandboxReq, CreateSandboxResp, HealthResp, LogsResp,
    OkResp, PendingDestDto, PublishPortReq, PublishedPort, PullImagesReq, PullImagesResp,
    RemovePolicyRuleReq, SandboxDetail, SandboxSummary, SaveTemplateReq, SetPolicyPresetReq,
    StoredPolicyDto, TemplateInfo, UpdateSandboxReq, UpdateSandboxResp, VmmProbeResp,
    WindowsBuildBaseReq, WindowsBuildReq, WindowsFetchReq, WindowsFetchResp, WindowsImportReq,
    WindowsSourceInfo,
};
use hyper::Method;
use osbx_proto::{
    CHUNK, CP_GET, CP_PUT, CpRequest, ERROR, EXEC, EXIT, ExecRequest, OK, RESIZE, STDERR, STDIN,
    STDIN_EOF, STDOUT, resize_payload,
};
use std::io::{self, Read, Write};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Client for talking to a local or remote `osbxd` engine daemon.
pub struct EngineClient {
    cfg: ClientConfig,
    tls_client: Option<Arc<rustls::ClientConfig>>,
    rt: tokio::runtime::Runtime,
}

impl EngineClient {
    /// Create a new engine client from `cfg`.
    pub fn new(cfg: ClientConfig) -> io::Result<Self> {
        cfg.validate()?;
        let tls_client = match &cfg.endpoint {
            Endpoint::Http { tls: true, .. } => {
                Some(build_client_config(cfg.tls_ca_pem.as_deref())?)
            }
            _ => None,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self {
            cfg,
            tls_client,
            rt,
        })
    }

    /// True if targeting a remote network engine rather than local IPC.
    pub fn is_remote(&self) -> bool {
        self.cfg.endpoint.is_remote()
    }

    /// The configured engine endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.cfg.endpoint
    }

    /// `GET /v1/health`.
    pub fn health(&self) -> io::Result<HealthResp> {
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            "/v1/health",
            None,
        ))
    }

    /// `GET /v1/sandboxes`.
    pub fn list_sandboxes(&self) -> io::Result<Vec<SandboxSummary>> {
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            "/v1/sandboxes",
            None,
        ))
    }

    /// `GET /v1/sandboxes/{name}` (`Ok(None)` when not found).
    pub fn get_sandbox(&self, name: &str) -> io::Result<Option<SandboxDetail>> {
        let path = format!("/v1/sandboxes/{}", url_encode(name));
        match self.rt.block_on(send_json::<(), SandboxDetail>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            &path,
            None,
        )) {
            Ok(d) => Ok(Some(d)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `POST /v1/sandboxes` (streams progress logs to `on_log`).
    pub fn create_sandbox(
        &self,
        req: &CreateSandboxReq,
        on_log: impl FnMut(&str),
    ) -> io::Result<CreateSandboxResp> {
        self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/sandboxes",
            Some(req),
            on_log,
        ))
    }

    /// `PATCH /v1/sandboxes/{name}`.
    pub fn update_sandbox(
        &self,
        name: &str,
        req: &UpdateSandboxReq,
    ) -> io::Result<UpdateSandboxResp> {
        let path = format!("/v1/sandboxes/{}", url_encode(name));
        self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::PATCH,
            &path,
            Some(req),
        ))
    }

    /// `POST /v1/sandboxes/{name}/start` (streams progress logs to `on_log`).
    pub fn start_sandbox(&self, name: &str, on_log: impl FnMut(&str)) -> io::Result<()> {
        let path = format!("/v1/sandboxes/{}/start", url_encode(name));
        let _: OkResp = self.rt.block_on(send_ndjson::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            &path,
            None,
            on_log,
        ))?;
        Ok(())
    }

    /// `POST /v1/sandboxes/{name}/stop`.
    pub fn stop_sandbox(&self, name: &str) -> io::Result<()> {
        let path = format!("/v1/sandboxes/{}/stop", url_encode(name));
        let _: OkResp = self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            &path,
            None,
        ))?;
        Ok(())
    }

    /// `DELETE /v1/sandboxes/{name}?force={force}`.
    pub fn remove_sandbox(&self, name: &str, force: bool) -> io::Result<()> {
        let path = format!("/v1/sandboxes/{}?force={force}", url_encode(name));
        let _: OkResp = self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::DELETE,
            &path,
            None,
        ))?;
        Ok(())
    }

    /// `GET /v1/sandboxes/{name}/ports`.
    pub fn list_ports(&self, name: &str) -> io::Result<Vec<PublishedPort>> {
        let path = format!("/v1/sandboxes/{}/ports", url_encode(name));
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            &path,
            None,
        ))
    }

    /// `POST /v1/sandboxes/{name}/ports`.
    pub fn publish_port(&self, name: &str, host: &str, guest: u16) -> io::Result<PublishedPort> {
        let path = format!("/v1/sandboxes/{}/ports", url_encode(name));
        self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            &path,
            Some(&PublishPortReq {
                host: host.to_owned(),
                guest,
            }),
        ))
    }

    /// `GET /v1/sandboxes/{name}/logs`.
    pub fn logs(&self, name: &str) -> io::Result<String> {
        let path = format!("/v1/sandboxes/{}/logs", url_encode(name));
        let resp: LogsResp = self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            &path,
            None,
        ))?;
        Ok(resp.console)
    }

    /// `GET /v1/templates`.
    pub fn list_templates(&self) -> io::Result<Vec<TemplateInfo>> {
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            "/v1/templates",
            None,
        ))
    }

    /// `POST /v1/templates`.
    pub fn save_template(&self, sandbox: &str, template: &str) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/templates",
            Some(&SaveTemplateReq {
                sandbox: sandbox.to_owned(),
                template: template.to_owned(),
            }),
        ))?;
        Ok(())
    }

    /// `POST /v1/images/pull`.
    pub fn pull_images(
        &self,
        req: &PullImagesReq,
        on_log: impl FnMut(&str),
    ) -> io::Result<PullImagesResp> {
        self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/images/pull",
            Some(req),
            on_log,
        ))
    }

    /// `GET /v1/policy`.
    pub fn policy_get(&self) -> io::Result<StoredPolicyDto> {
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            "/v1/policy",
            None,
        ))
    }

    /// `PUT /v1/policy/preset`.
    pub fn policy_init(&self, preset: &str) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::PUT,
            "/v1/policy/preset",
            Some(&SetPolicyPresetReq {
                preset: preset.to_owned(),
            }),
        ))?;
        Ok(())
    }

    /// `POST /v1/policy/rules`.
    pub fn policy_add(
        &self,
        action: &str,
        dests: &[String],
        sandbox: Option<String>,
    ) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/policy/rules",
            Some(&AddPolicyRulesReq {
                action: action.to_owned(),
                dests: dests.to_vec(),
                sandbox,
            }),
        ))?;
        Ok(())
    }

    /// `DELETE /v1/policy/rules`.
    pub fn policy_rm(&self, dest: &str, sandbox: Option<String>) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::DELETE,
            "/v1/policy/rules",
            Some(&RemovePolicyRuleReq {
                dest: dest.to_owned(),
                sandbox,
            }),
        ))?;
        Ok(())
    }

    /// `GET /v1/sandboxes/{name}/policy/pending`.
    pub fn policy_pending(&self, name: &str) -> io::Result<Vec<PendingDestDto>> {
        let path = format!("/v1/sandboxes/{}/policy/pending", url_encode(name));
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            &path,
            None,
        ))
    }

    /// `POST /v1/sandboxes/{name}/policy/approve`.
    pub fn policy_approve(
        &self,
        name: &str,
        dests: &[String],
        all_sandboxes: bool,
    ) -> io::Result<()> {
        let path = format!("/v1/sandboxes/{}/policy/approve", url_encode(name));
        let _: OkResp = self.rt.block_on(send_json(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            &path,
            Some(&ApprovePolicyReq {
                dests: dests.to_vec(),
                all_sandboxes,
            }),
        ))?;
        Ok(())
    }

    /// `GET /v1/vmm/probe`.
    pub fn vmm_probe(&self, run_guest: bool, require_nested: bool) -> io::Result<VmmProbeResp> {
        let path = format!("/v1/vmm/probe?run_guest={run_guest}&require_nested={require_nested}");
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            &path,
            None,
        ))
    }

    /// `GET /v1/windows/sources`.
    pub fn windows_sources(&self) -> io::Result<Vec<WindowsSourceInfo>> {
        self.rt.block_on(send_json::<(), _>(
            &self.cfg,
            self.tls_client.clone(),
            Method::GET,
            "/v1/windows/sources",
            None,
        ))
    }

    /// `POST /v1/windows/fetch`.
    pub fn windows_fetch(
        &self,
        source: &str,
        accept_eula: bool,
        on_log: impl FnMut(&str),
    ) -> io::Result<String> {
        let resp: WindowsFetchResp = self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/windows/fetch",
            Some(&WindowsFetchReq {
                source: source.to_owned(),
                accept_eula,
            }),
            on_log,
        ))?;
        Ok(resp.path)
    }

    /// `POST /v1/windows/build-base`.
    pub fn windows_build_base(
        &self,
        req: &WindowsBuildBaseReq,
        on_log: impl FnMut(&str),
    ) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/windows/build-base",
            Some(req),
            on_log,
        ))?;
        Ok(())
    }

    /// `POST /v1/windows/import`.
    pub fn windows_import(
        &self,
        req: &WindowsImportReq,
        on_log: impl FnMut(&str),
    ) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/windows/import",
            Some(req),
            on_log,
        ))?;
        Ok(())
    }

    /// `POST /v1/windows/build`.
    pub fn windows_build(&self, req: &WindowsBuildReq, on_log: impl FnMut(&str)) -> io::Result<()> {
        let _: OkResp = self.rt.block_on(send_ndjson(
            &self.cfg,
            self.tls_client.clone(),
            Method::POST,
            "/v1/windows/build",
            Some(req),
            on_log,
        ))?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Upgraded `osbx-proto` streaming operations
    // -----------------------------------------------------------------------

    /// Run `req` over an upgraded `POST /v1/sandboxes/{name}/exec` stream with optional interactive
    /// stdin chunks and terminal resize events.
    pub fn exec_stream(
        &self,
        name: &str,
        req: ExecRequest,
        stdin_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
        resize_rx: Option<mpsc::UnboundedReceiver<(u16, u16)>>,
        stdout: &mut dyn Write,
        stderr: &mut dyn Write,
    ) -> io::Result<i32> {
        let path = format!("/v1/sandboxes/{}/exec", url_encode(name));
        self.rt.block_on(async {
            let io = upgrade_proto(&self.cfg, self.tls_client.clone(), &path).await?;
            let (mut reader, mut writer) = tokio::io::split(io);
            let payload = serde_json::to_vec(&req).map_err(io::Error::other)?;
            write_frame_async(&mut writer, EXEC, &payload).await?;

            let writer_task = tokio::spawn(async move {
                let mut stdin_rx = stdin_rx;
                let mut resize_rx = resize_rx;
                if stdin_rx.is_none() {
                    let _ = write_frame_async(&mut writer, STDIN_EOF, &[]).await;
                }
                loop {
                    tokio::select! {
                        msg = async {
                            match stdin_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match msg {
                                Some(chunk) => {
                                    if write_frame_async(&mut writer, STDIN, &chunk).await.is_err() {
                                        break;
                                    }
                                }
                                None => {
                                    stdin_rx = None;
                                    if write_frame_async(&mut writer, STDIN_EOF, &[]).await.is_err() {
                                        break;
                                    }
                                    if resize_rx.is_none() {
                                        break;
                                    }
                                }
                            }
                        }
                        sz = async {
                            match resize_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match sz {
                                Some((r, c)) => {
                                    if write_frame_async(&mut writer, RESIZE, &resize_payload(r, c)).await.is_err() {
                                        break;
                                    }
                                }
                                None => {
                                    resize_rx = None;
                                    if stdin_rx.is_none() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            });

            let code = loop {
                match read_frame_async(&mut reader).await? {
                    Some((STDOUT, d)) => {
                        stdout.write_all(&d)?;
                        stdout.flush()?;
                    }
                    Some((STDERR, d)) => {
                        stderr.write_all(&d)?;
                        stderr.flush()?;
                    }
                    Some((EXIT, d)) if d.len() == 4 => {
                        break i32::from_le_bytes(d.try_into().unwrap());
                    }
                    Some((ERROR, d)) => {
                        writer_task.abort();
                        return Err(io::Error::other(String::from_utf8_lossy(&d).into_owned()));
                    }
                    Some(_) => {}
                    None => break 255,
                }
            };
            writer_task.abort();
            Ok(code)
        })
    }

    /// Run a non-interactive command with optional `input` reader and capture stdout/stderr.
    pub fn exec_capture(
        &self,
        name: &str,
        req: ExecRequest,
        input: Option<Box<dyn Read + Send>>,
    ) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
        let stdin_rx = input.map(|mut reader| {
            let (tx, rx) = mpsc::unbounded_channel();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            rx
        });
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = self.exec_stream(name, req, stdin_rx, None, &mut out, &mut err)?;
        Ok((code, out, err))
    }

    /// Native `CP_PUT` stream over `POST /v1/sandboxes/{name}/cp-put`.
    /// Returns `Ok(None)` if a legacy pre-W3 Windows guest agent rejected `CP_PUT`.
    pub fn cp_put_native(
        &self,
        name: &str,
        req: CpRequest,
        mut input: Box<dyn Read + Send>,
    ) -> io::Result<Option<()>> {
        let path = format!("/v1/sandboxes/{}/cp-put", url_encode(name));
        self.rt.block_on(async {
            let io = upgrade_proto(&self.cfg, self.tls_client.clone(), &path).await?;
            let (mut reader, mut writer) = tokio::io::split(io);
            let payload = serde_json::to_vec(&req).map_err(io::Error::other)?;
            write_frame_async(&mut writer, CP_PUT, &payload).await?;

            let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
            std::thread::spawn(move || {
                let mut buf = vec![0u8; CHUNK];
                loop {
                    match input.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                    }
                }
            });

            let sender = tokio::spawn(async move {
                while let Some(chunk) = rx.recv().await {
                    if write_frame_async(&mut writer, STDIN, &chunk).await.is_err() {
                        return;
                    }
                }
                let _ = write_frame_async(&mut writer, STDIN_EOF, &[]).await;
            });

            let res = match read_frame_async(&mut reader).await? {
                Some((OK, _)) => Ok(Some(())),
                Some((ERROR, msg)) => {
                    let text = String::from_utf8_lossy(&msg).into_owned();
                    if text.contains("unexpected frame") {
                        Ok(None)
                    } else {
                        Err(io::Error::other(format!(
                            "copy into sandbox failed: {text}"
                        )))
                    }
                }
                other => Err(io::Error::other(format!(
                    "copy into sandbox failed: unexpected reply {other:?}"
                ))),
            };
            sender.abort();
            res
        })
    }

    /// Native `CP_GET` stream over `POST /v1/sandboxes/{name}/cp-get`.
    /// Returns `Ok(None)` if a legacy pre-W3 Windows guest agent rejected `CP_GET`.
    pub fn cp_get_native(&self, name: &str, guest_path: String) -> io::Result<Option<Vec<u8>>> {
        let path = format!("/v1/sandboxes/{}/cp-get", url_encode(name));
        self.rt.block_on(async {
            let io = upgrade_proto(&self.cfg, self.tls_client.clone(), &path).await?;
            let (mut reader, mut writer) = tokio::io::split(io);
            let req = CpRequest {
                path: guest_path,
                rename: None,
            };
            let payload = serde_json::to_vec(&req).map_err(io::Error::other)?;
            write_frame_async(&mut writer, CP_GET, &payload).await?;

            let mut data = Vec::new();
            loop {
                match read_frame_async(&mut reader).await? {
                    Some((STDOUT, chunk)) => data.extend_from_slice(&chunk),
                    Some((OK, _)) => return Ok(Some(data)),
                    Some((ERROR, msg)) => {
                        let text = String::from_utf8_lossy(&msg).into_owned();
                        if text.contains("unexpected frame") {
                            return Ok(None);
                        }
                        return Err(io::Error::other(format!(
                            "copy out of sandbox failed: {text}"
                        )));
                    }
                    Some(_) => {}
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "agent closed connection during cp-get",
                        ));
                    }
                }
            }
        })
    }
}

/// Minimal percent-encoding for path segments (sandbox names are `[A-Za-z0-9._-]`, so this is
/// defensive for any caller).
pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
