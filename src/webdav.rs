use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use anyhow::Result;
use dashmap::DashMap;
use dav_server::{body::Body, DavConfig, DavHandler};
use headers::{authorization::Basic, Authorization, HeaderMapExt};
use hyper::service::Service;
use hyper::{Method, Request, Response};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::net::TcpListener;
use tracing::{debug, error, info, warn};

use crate::vfs::QuarkDriveFileSystem;

pub type QrSessionStore = Arc<DashMap<String, (String, std::time::Instant)>>;

const QR_SESSION_TTL: std::time::Duration = std::time::Duration::from_secs(300);

fn prune_expired_qr_sessions(
    sessions: &DashMap<String, (String, std::time::Instant)>,
    ttl: std::time::Duration,
) {
    sessions.retain(|_, (_, created_at)| created_at.elapsed() < ttl);
}

pub struct WebDavServer {
    pub host: String,
    pub port: u16,
    pub auth_user: Option<String>,
    pub auth_password: Option<String>,
    pub handler: DavHandler,
    pub fs: QuarkDriveFileSystem,
    pub strip_prefix: Option<String>,
    pub qr_sessions: QrSessionStore,
    pub access_log_deduper: RangeLogDeduper,
}

fn is_benign_connection_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(he) = e.downcast_ref::<hyper::Error>()
            && (he.is_incomplete_message() || he.is_canceled() || he.is_closed())
        {
            return true;
        }
        if let Some(ioe) = e.downcast_ref::<io::Error>()
            && matches!(
                ioe.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            )
        {
            return true;
        }
        cur = e.source();
    }
    false
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

impl WebDavServer {
    pub async fn serve(self) -> Result<()> {
        let addr = (self.host, self.port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;

        let make_svc = MakeSvc {
            auth_user: self.auth_user.clone(),
            auth_password: self.auth_password.clone(),
            handler: self.handler.clone(),
            fs: self.fs.clone(),
            strip_prefix: self.strip_prefix.clone(),
            qr_sessions: self.qr_sessions.clone(),
            access_log_deduper: self.access_log_deduper.clone(),
        };

        let listener = TcpListener::bind(&addr).await?;
        info!("listening on http://{}", listener.local_addr()?);

        let shutdown = shutdown_signal();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    info!("shutdown signal received, stopping WebDAV server");
                    break;
                }
                accept_res = listener.accept() => {
                    let (tcp, remote_addr) = accept_res?;
                    let io = TokioIo::new(tcp);
                    let make_svc = make_svc.clone();

                    tokio::spawn(async move {
                        let service = match make_svc.call(Some(remote_addr)).await {
                            Ok(service) => service,
                            Err(_) => return,
                        };

                        if let Err(e) = auto::Builder::new(TokioExecutor::new())
                            .serve_connection(io, service)
                            .await
                        {
                            if is_benign_connection_error(e.as_ref()) {
                                debug!("HTTP client disconnected: {}", e);
                            } else {
                                error!("HTTP serve error: {}", e);
                            }
                        }
                    });
                }
            }
        }

        Ok(())
    }
}

#[derive(Clone)]
pub struct QuarkDriveWebDav {
    auth_user: Option<String>,
    auth_password: Option<String>,
    handler: DavHandler,
    fs: QuarkDriveFileSystem,
    strip_prefix: Option<String>,
    qr_sessions: QrSessionStore,
    access_log_deduper: RangeLogDeduper,
    remote_addr: Option<SocketAddr>,
}

const RANGE_LOG_DEDUP_MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone, Copy)]
struct RangeLogEntry {
    last_logged_at: std::time::Instant,
    suppressed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RangeLogDecision {
    Emit { suppressed: u64 },
    Suppress,
}

#[derive(Clone)]
pub struct RangeLogDeduper {
    window: std::time::Duration,
    entries: Arc<DashMap<(String, String, String), RangeLogEntry>>,
}

impl RangeLogDeduper {
    pub fn new(window: std::time::Duration) -> Self {
        Self {
            window,
            entries: Arc::new(DashMap::new()),
        }
    }

    fn check(&self, ip: &str, user: &str, path: &str) -> RangeLogDecision {
        self.check_at(ip, user, path, std::time::Instant::now())
    }

    fn check_at(
        &self,
        ip: &str,
        user: &str,
        path: &str,
        now: std::time::Instant,
    ) -> RangeLogDecision {
        if self.window.is_zero() {
            return RangeLogDecision::Emit { suppressed: 0 };
        }
        // Prune before acquiring any entry guard so `retain` cannot deadlock.
        if self.entries.len() >= RANGE_LOG_DEDUP_MAX_ENTRIES {
            self.prune_at(now);
        }
        let key = (ip.to_string(), user.to_string(), path.to_string());
        match self.entries.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut occ) => {
                let entry = occ.get_mut();
                if now.saturating_duration_since(entry.last_logged_at) >= self.window {
                    let suppressed = entry.suppressed;
                    entry.last_logged_at = now;
                    entry.suppressed = 0;
                    RangeLogDecision::Emit { suppressed }
                } else {
                    entry.suppressed = entry.suppressed.saturating_add(1);
                    RangeLogDecision::Suppress
                }
            }
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(RangeLogEntry {
                    last_logged_at: now,
                    suppressed: 0,
                });
                RangeLogDecision::Emit { suppressed: 0 }
            }
        }
    }

    fn prune_at(&self, now: std::time::Instant) {
        self.entries
            .retain(|_, v| now.saturating_duration_since(v.last_logged_at) < self.window);
        if self.entries.len() >= RANGE_LOG_DEDUP_MAX_ENTRIES {
            self.entries.clear();
        }
    }
}

fn is_dedupable_range_access(
    method: &Method,
    status: hyper::StatusCode,
    range: Option<&str>,
) -> bool {
    method == Method::GET
        && (status == hyper::StatusCode::PARTIAL_CONTENT
            || (status == hyper::StatusCode::OK && range.is_some()))
}

struct AccessLogRecord<'a> {
    ip: &'a str,
    user: Option<&'a str>,
    method: &'a Method,
    decoded_path: &'a str,
    range: Option<&'a str>,
    status: hyper::StatusCode,
    elapsed_ms: u128,
}

fn resolve_client_ip(remote_addr: Option<SocketAddr>, headers: &hyper::HeaderMap) -> String {
    let Some(addr) = remote_addr else {
        return "-".to_string();
    };
    if addr.ip().is_loopback() {
        if let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').map(str::trim).find(|s| !s.is_empty()))
        {
            return xff.to_string();
        }
        if let Some(xri) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return xri.to_string();
        }
    }
    addr.ip().to_string()
}

fn log_access(deduper: &RangeLogDeduper, rec: &AccessLogRecord<'_>) {
    let code = rec.status.as_u16();
    let user = rec.user.unwrap_or("-");
    let range = rec.range.unwrap_or("-");
    if code == 401 || code == 403 || rec.status.is_server_error() {
        warn!(
            target: "quarkdrive_webdav::access",
            ip = rec.ip,
            user,
            method = %rec.method,
            path = rec.decoded_path,
            range,
            status = code,
            elapsed_ms = rec.elapsed_ms,
            "http access"
        );
    } else if is_dedupable_range_access(rec.method, rec.status, rec.range) {
        match deduper.check(rec.ip, user, rec.decoded_path) {
            RangeLogDecision::Suppress => {
                debug!(
                    target: "quarkdrive_webdav::access",
                    ip = rec.ip,
                    user,
                    method = %rec.method,
                    path = rec.decoded_path,
                    range,
                    status = code,
                    elapsed_ms = rec.elapsed_ms,
                    "http access (deduped range)"
                );
            }
            RangeLogDecision::Emit { suppressed: 0 } => {
                info!(
                    target: "quarkdrive_webdav::access",
                    ip = rec.ip,
                    user,
                    method = %rec.method,
                    path = rec.decoded_path,
                    range,
                    status = code,
                    elapsed_ms = rec.elapsed_ms,
                    "http access"
                );
            }
            RangeLogDecision::Emit { suppressed } => {
                info!(
                    target: "quarkdrive_webdav::access",
                    ip = rec.ip,
                    user,
                    method = %rec.method,
                    path = rec.decoded_path,
                    range,
                    status = code,
                    elapsed_ms = rec.elapsed_ms,
                    suppressed,
                    "http access"
                );
            }
        }
    } else {
        info!(
            target: "quarkdrive_webdav::access",
            ip = rec.ip,
            user,
            method = %rec.method,
            path = rec.decoded_path,
            range,
            status = code,
            elapsed_ms = rec.elapsed_ms,
            "http access"
        );
    }
}

fn normalized_strip_prefix(strip_prefix: Option<&str>) -> &str {
    strip_prefix
        .map(|p| p.trim_end_matches('/'))
        .filter(|p| !p.is_empty() && *p != "/")
        .unwrap_or("")
}

fn matches_strip_prefix(req_path: &str, strip_prefix: Option<&str>) -> bool {
    let prefix = normalized_strip_prefix(strip_prefix);
    if prefix.is_empty() {
        return true;
    }
    req_path == prefix || req_path.starts_with(&format!("{}/", prefix))
}

fn qr_subpath<'a>(req_path: &'a str, strip_prefix: Option<&str>) -> Option<&'a str> {
    if !matches_strip_prefix(req_path, strip_prefix) {
        return None;
    }
    let prefix = normalized_strip_prefix(strip_prefix);
    let rel = if prefix.is_empty() {
        req_path
    } else {
        req_path.strip_prefix(prefix)?
    };
    match rel {
        "/_qr" | "/_qr/" => Some(""),
        "/_qr/status" => Some("status"),
        "/_qr/generate" => Some("generate"),
        "/_qr/poll" => Some("poll"),
        _ => None,
    }
}

async fn read_body_limited(mut body: hyper::body::Incoming, max_bytes: usize) -> Result<Vec<u8>, ()> {
    use hyper::body::Body as _;
    let mut out = Vec::new();
    while let Some(frame_res) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
        let frame = frame_res.map_err(|_| ())?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > max_bytes {
                return Err(());
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

fn json_response(status: hyper::StatusCode, value: serde_json::Value) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("Content-Type", "application/json; charset=utf-8")
        .header("Cache-Control", "no-store")
        .body(Body::from(value.to_string()))
        .unwrap()
}

fn render_qr_page_html(base_prefix: &str) -> String {
    let qr_base = format!("{}/_qr", base_prefix);
    let home_href = if base_prefix.is_empty() {
        "/".to_string()
    } else {
        format!("{}/", base_prefix)
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuarkDrive WebDAV - 扫码更新 Cookie</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f5f5; color: #222; display: flex; align-items: center; justify-content: center; min-height: 100vh; padding: 16px; }}
.card {{ background: #fff; border-radius: 12px; padding: 28px 24px; max-width: 420px; width: 100%; box-shadow: 0 2px 12px rgba(0,0,0,0.08); text-align: center; }}
h1 {{ font-size: 20px; margin-bottom: 12px; }}
.status {{ font-size: 14px; padding: 10px 12px; border-radius: 8px; margin-bottom: 18px; background: #f3f4f6; color: #374151; }}
.status.ok {{ background: #ecfdf5; color: #065f46; }}
.status.warn {{ background: #fef3c7; color: #92400e; }}
.status.err {{ background: #fee2e2; color: #991b1b; }}
button {{ background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 10px 20px; font-size: 15px; cursor: pointer; }}
button:disabled {{ background: #93c5fd; cursor: not-allowed; }}
#qr-box {{ margin: 18px auto 12px; display: flex; justify-content: center; }}
#qr-box svg {{ width: 220px; height: 220px; border: 1px solid #eee; border-radius: 8px; }}
.hint {{ font-size: 13px; color: #666; margin-top: 8px; word-break: break-all; }}
.links {{ margin-top: 18px; font-size: 13px; }}
.links a {{ color: #2563eb; text-decoration: none; }}
.links a:hover {{ text-decoration: underline; }}
</style>
</head>
<body>
<div class="card">
  <h1>QuarkDrive 扫码热更新 Cookie</h1>
  <div id="health" class="status">正在检测当前登录状态...</div>
  <button id="btn-gen" type="button">生成登录二维码</button>
  <div id="qr-box"></div>
  <div id="qr-msg" class="hint"></div>
  <div id="qr-link" class="hint"></div>
  <div class="links"><a href="{home_href}">返回文件列表</a></div>
</div>
<script>
const QR_BASE = {qr_base_json};
let pollTimer = null;
function fmtSize(n) {{
  const u = ['B','KB','MB','GB','TB'];
  let i = 0, v = n || 0;
  while (v >= 1024 && i < u.length - 1) {{ v /= 1024; i++; }}
  return v.toFixed(i === 0 ? 0 : 1) + ' ' + u[i];
}}
async function checkStatus() {{
  const el = document.getElementById('health');
  try {{
    const r = await fetch(QR_BASE + '/status', {{ cache: 'no-store' }});
    const d = await r.json();
    if (d.valid) {{
      el.className = 'status ok';
      el.textContent = 'Cookie 有效 · 已用 ' + fmtSize(d.used) + ' / 总计 ' + fmtSize(d.total);
    }} else if (!d.has_cookie) {{
      el.className = 'status warn';
      el.textContent = '尚未配置 Cookie，请点击下方按钮扫码登录';
    }} else {{
      el.className = 'status err';
      el.textContent = 'Cookie 可能已失效：' + (d.message || '请重新扫码');
    }}
  }} catch (e) {{
    el.className = 'status err';
    el.textContent = '状态检测失败：' + e;
  }}
}}
async function pollToken(token) {{
  const msg = document.getElementById('qr-msg');
  try {{
    const r = await fetch(QR_BASE + '/poll', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ token }}),
      cache: 'no-store'
    }});
    const d = await r.json();
    if (d.status === 'pending') {{
      msg.textContent = '等待手机夸克 App 扫码...';
    }} else if (d.status === 'scanned') {{
      msg.textContent = '已扫码，请在手机夸克 App 上点击确认登录...';
    }} else if (d.status === 'confirmed') {{
      clearInterval(pollTimer);
      pollTimer = null;
      msg.textContent = d.persisted
        ? '更新成功！新 Cookie 已热加载并写入持久化文件（共 ' + d.cookie_count + ' 项）。'
        : '更新成功！新 Cookie 已热加载到内存（未配置 --cookie-file，重启后会失效）。';
      document.getElementById('btn-gen').disabled = false;
      checkStatus();
    }} else if (d.status === 'expired') {{
      clearInterval(pollTimer); pollTimer = null;
      msg.textContent = '二维码已过期，请重新生成。';
      document.getElementById('btn-gen').disabled = false;
    }} else if (d.status === 'cancelled') {{
      clearInterval(pollTimer); pollTimer = null;
      msg.textContent = '已在手机端取消登录。';
      document.getElementById('btn-gen').disabled = false;
    }} else {{
      clearInterval(pollTimer); pollTimer = null;
      msg.textContent = '登录失败：' + (d.message || d.status);
      document.getElementById('btn-gen').disabled = false;
    }}
  }} catch (e) {{
    msg.textContent = '轮询出错：' + e;
  }}
}}
document.getElementById('btn-gen').addEventListener('click', async () => {{
  if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
  const btn = document.getElementById('btn-gen');
  const box = document.getElementById('qr-box');
  const msg = document.getElementById('qr-msg');
  const link = document.getElementById('qr-link');
  btn.disabled = true;
  box.innerHTML = '';
  link.textContent = '';
  msg.textContent = '正在获取二维码...';
  try {{
    const r = await fetch(QR_BASE + '/generate', {{ method: 'POST', cache: 'no-store' }});
    const d = await r.json();
    if (!r.ok || !d.token) {{
      msg.textContent = '获取失败：' + (d.message || r.status);
      btn.disabled = false;
      return;
    }}
    box.innerHTML = d.qr_svg;
    msg.textContent = '请使用手机夸克 App 扫描二维码';
    link.textContent = d.qr_url;
    btn.disabled = false;
    pollTimer = setInterval(() => pollToken(d.token), 2000);
  }} catch (e) {{
    msg.textContent = '请求失败：' + e;
    btn.disabled = false;
  }}
}});
checkStatus();
</script>
</body>
</html>"#,
        home_href = html_escape(&home_href),
        qr_base_json = serde_json::to_string(&qr_base).unwrap_or_else(|_| "\"/_qr\"".to_string()),
    )
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

impl QuarkDriveWebDav {
    fn is_browser_request(req: &Request<hyper::body::Incoming>) -> bool {
        if req.method() != Method::GET {
            return false;
        }
        if let Some(accept) = req.headers().get("accept")
            && let Ok(accept_str) = accept.to_str()
        {
            return accept_str.contains("text/html");
        }
        false
    }

    fn compute_fs_path(&self, req_path: &str) -> PathBuf {
        let path = if let Some(ref prefix) = self.strip_prefix {
            let prefix = prefix.trim_end_matches('/');
            req_path
                .strip_prefix(prefix)
                .unwrap_or(req_path)
        } else {
            req_path
        };

        let path = path.trim_start_matches('/');
        let path = path.trim_end_matches('/');
        let path = percent_decode(path);

        if self.fs.root == Path::new("/") {
            if path.is_empty() {
                PathBuf::from("/")
            } else {
                PathBuf::from("/").join(&path)
            }
        } else if path.is_empty() {
            self.fs.root.clone()
        } else {
            self.fs.root.join(&path)
        }
    }

    async fn handle_browser_request(
        &self,
        req_path: &str,
        force_refresh: bool,
    ) -> Option<Response<Body>> {
        if !matches_strip_prefix(req_path, self.strip_prefix.as_deref()) {
            return None;
        }
        let fs_path = self.compute_fs_path(req_path);
        let cache_key = crate::cache::normalize_cache_key(&fs_path.to_string_lossy());
        if force_refresh {
            self.fs.dir_cache.invalidate(Path::new(&cache_key)).await;
            return Some(
                Response::builder()
                    .status(hyper::StatusCode::FOUND)
                    .header("Location", req_path)
                    .header("Cache-Control", "no-store")
                    .body(Body::empty())
                    .unwrap(),
            );
        }
        if cache_key != "/"
            && let Ok(Some(entry)) = self.fs.get_file(fs_path.clone()).await
            && !entry.dir
        {
            return None;
        }
        debug!(req_path = %req_path, fs_path = %fs_path.display(), cache_key = %cache_key, "browser: checking path");

        let files = self.fs.dir_cache.get_or_insert(&cache_key).await?;
        debug!(req_path = %req_path, count = files.len(), "browser: directory listing");

        let html = render_directory_html_with_prefix(req_path, self.strip_prefix.as_deref(), &files);
        Some(
            Response::builder()
                .status(200)
                .header("Content-Type", "text/html; charset=utf-8")
                .body(Body::from(html))
                .unwrap(),
        )
    }

    async fn handle_qr_request(
        &self,
        method: &Method,
        subpath: &str,
        body: hyper::body::Incoming,
    ) -> Response<Body> {
        let base_prefix = normalized_strip_prefix(self.strip_prefix.as_deref());
        match (method, subpath) {
            (&Method::GET, "") => Response::builder()
                .status(200)
                .header("Content-Type", "text/html; charset=utf-8")
                .header("Cache-Control", "no-store")
                .body(Body::from(render_qr_page_html(base_prefix)))
                .unwrap(),
            (&Method::GET, "status") => {
                let has_cookie = self.fs.drive.has_cookie();
                match self.fs.drive.check_health().await {
                    Ok((used, total)) => json_response(
                        hyper::StatusCode::OK,
                        serde_json::json!({
                            "has_cookie": has_cookie,
                            "valid": true,
                            "used": used,
                            "total": total,
                            "message": "ok"
                        }),
                    ),
                    Err(e) => json_response(
                        hyper::StatusCode::OK,
                        serde_json::json!({
                            "has_cookie": has_cookie,
                            "valid": false,
                            "used": 0,
                            "total": 0,
                            "message": e.to_string()
                        }),
                    ),
                }
            }
            (&Method::POST, "generate") => {
                let client = match crate::qr::QrLoginClient::new() {
                    Ok(c) => c,
                    Err(e) => {
                        return json_response(
                            hyper::StatusCode::INTERNAL_SERVER_ERROR,
                            serde_json::json!({ "message": e.to_string() }),
                        );
                    }
                };
                let session = match client.generate().await {
                    Ok(s) => s,
                    Err(e) => {
                        return json_response(
                            hyper::StatusCode::BAD_GATEWAY,
                            serde_json::json!({ "message": e.to_string() }),
                        );
                    }
                };
                let qr_svg = match crate::qr::render_qr_svg(&session.qr_url) {
                    Ok(s) => s,
                    Err(e) => {
                        return json_response(
                            hyper::StatusCode::INTERNAL_SERVER_ERROR,
                            serde_json::json!({ "message": e.to_string() }),
                        );
                    }
                };
                prune_expired_qr_sessions(&self.qr_sessions, QR_SESSION_TTL);
                if self.qr_sessions.len() >= 64
                    && let Some(oldest_key) = self
                        .qr_sessions
                        .iter()
                        .min_by_key(|entry| entry.value().1)
                        .map(|entry| entry.key().clone())
                {
                    self.qr_sessions.remove(&oldest_key);
                }
                self.qr_sessions.insert(
                    session.token.clone(),
                    (session.request_id, std::time::Instant::now()),
                );
                json_response(
                    hyper::StatusCode::OK,
                    serde_json::json!({
                        "token": session.token,
                        "qr_url": session.qr_url,
                        "qr_svg": qr_svg
                    }),
                )
            }
            (&Method::POST, "poll") => {
                let raw = match read_body_limited(body, 4096).await {
                    Ok(b) => b,
                    Err(()) => {
                        return json_response(
                            hyper::StatusCode::BAD_REQUEST,
                            serde_json::json!({ "status": "failed", "message": "invalid request body" }),
                        );
                    }
                };
                #[derive(serde::Deserialize)]
                struct PollReq {
                    token: String,
                }
                let Ok(req) = serde_json::from_slice::<PollReq>(&raw) else {
                    return json_response(
                        hyper::StatusCode::BAD_REQUEST,
                        serde_json::json!({ "status": "failed", "message": "missing token" }),
                    );
                };
                prune_expired_qr_sessions(&self.qr_sessions, QR_SESSION_TTL);
                let Some(request_id) = self.qr_sessions.get(&req.token).map(|v| v.0.clone()) else {
                    return json_response(
                        hyper::StatusCode::BAD_REQUEST,
                        serde_json::json!({ "status": "expired", "message": "unknown or expired token" }),
                    );
                };
                let client = match crate::qr::QrLoginClient::new() {
                    Ok(c) => c,
                    Err(e) => {
                        return json_response(
                            hyper::StatusCode::INTERNAL_SERVER_ERROR,
                            serde_json::json!({ "status": "failed", "message": e.to_string() }),
                        );
                    }
                };
                match client.query(&req.token, &request_id).await {
                    Ok(crate::qr::QrPollStatus::Pending) => json_response(
                        hyper::StatusCode::OK,
                        serde_json::json!({ "status": "pending" }),
                    ),
                    Ok(crate::qr::QrPollStatus::Scanned) => json_response(
                        hyper::StatusCode::OK,
                        serde_json::json!({ "status": "scanned" }),
                    ),
                    Ok(crate::qr::QrPollStatus::Expired) => {
                        self.qr_sessions.remove(&req.token);
                        json_response(
                            hyper::StatusCode::OK,
                            serde_json::json!({ "status": "expired" }),
                        )
                    }
                    Ok(crate::qr::QrPollStatus::Cancelled) => {
                        self.qr_sessions.remove(&req.token);
                        json_response(
                            hyper::StatusCode::OK,
                            serde_json::json!({ "status": "cancelled" }),
                        )
                    }
                    Ok(crate::qr::QrPollStatus::Failed { status, message }) => {
                        self.qr_sessions.remove(&req.token);
                        json_response(
                            hyper::StatusCode::OK,
                            serde_json::json!({
                                "status": "failed",
                                "message": format!("status={}: {}", status, message)
                            }),
                        )
                    }
                    Ok(crate::qr::QrPollStatus::Confirmed(st)) => {
                        self.qr_sessions.remove(&req.token);
                        match client.exchange_service_ticket(&st).await {
                            Ok(cookies) => match self.fs.drive.replace_cookies(&cookies).await {
                                Ok(persisted) => {
                                    self.fs.dir_cache.invalidate_all();
                                    info!(
                                        cookie_count = cookies.len(),
                                        persisted = persisted,
                                        "quark cookie hot-reloaded via /_qr"
                                    );
                                    json_response(
                                        hyper::StatusCode::OK,
                                        serde_json::json!({
                                            "status": "confirmed",
                                            "persisted": persisted,
                                            "cookie_count": cookies.len()
                                        }),
                                    )
                                }
                                Err(e) => json_response(
                                    hyper::StatusCode::INTERNAL_SERVER_ERROR,
                                    serde_json::json!({
                                        "status": "failed",
                                        "message": format!("failed to persist cookie: {}", e)
                                    }),
                                ),
                            },
                            Err(e) => json_response(
                                hyper::StatusCode::BAD_GATEWAY,
                                serde_json::json!({
                                    "status": "failed",
                                    "message": format!("ticket exchange failed: {}", e)
                                }),
                            ),
                        }
                    }
                    Err(e) => json_response(
                        hyper::StatusCode::BAD_GATEWAY,
                        serde_json::json!({ "status": "failed", "message": e.to_string() }),
                    ),
                }
            }
            _ => Response::builder()
                .status(hyper::StatusCode::METHOD_NOT_ALLOWED)
                .header("Cache-Control", "no-store")
                .body(Body::from("Method Not Allowed"))
                .unwrap(),
        }
    }
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn format_size(size: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    const TB: u64 = 1024 * GB;

    if size >= TB {
        format!("{:.1} TB", size as f64 / TB as f64)
    } else if size >= GB {
        format!("{:.1} GB", size as f64 / GB as f64)
    } else if size >= MB {
        format!("{:.1} MB", size as f64 / MB as f64)
    } else if size >= KB {
        format!("{:.1} KB", size as f64 / KB as f64)
    } else {
        format!("{} B", size)
    }
}

fn format_timestamp(ts_millis: u64) -> String {
    let secs = (ts_millis / 1000) as i64;
    let dt = chrono::DateTime::from_timestamp(secs, 0);
    match dt {
        Some(dt) => {
            use chrono::FixedOffset;
            let china = FixedOffset::east_opt(8 * 3600).unwrap();
            dt.with_timezone(&china).format("%Y-%m-%d %H:%M").to_string()
        }
        None => "-".to_string(),
    }
}

#[cfg(test)]
fn render_directory_html(req_path: &str, files: &[crate::drive::QuarkFile]) -> String {
    render_directory_html_with_prefix(req_path, None, files)
}

fn render_directory_html_with_prefix(
    req_path: &str,
    strip_prefix: Option<&str>,
    files: &[crate::drive::QuarkFile],
) -> String {
    let base_prefix = strip_prefix
        .map(|p| p.trim_end_matches('/'))
        .filter(|p| !p.is_empty() && *p != "/")
        .unwrap_or("");
    let root_href = if base_prefix.is_empty() {
        "/".to_string()
    } else {
        format!("{}/", base_prefix)
    };

    let display_path = percent_decode(req_path);
    let display_path = if display_path.is_empty() || display_path == "/" {
        "/".to_string()
    } else {
        display_path
    };
    let rel_display = if !base_prefix.is_empty() {
        display_path
            .strip_prefix(base_prefix)
            .unwrap_or(&display_path)
    } else {
        &display_path
    };
    let rel_display = if rel_display.is_empty() {
        "/"
    } else {
        rel_display
    };

    let req_path_normalized = if req_path.ends_with('/') || req_path.is_empty() {
        req_path.to_string()
    } else {
        format!("{}/", req_path)
    };

    // Build breadcrumbs
    let mut breadcrumbs = format!(r#"<a href="{}">根目录</a>"#, html_escape(&root_href));
    if rel_display != "/" {
        let parts: Vec<&str> = rel_display.trim_matches('/').split('/').collect();
        let mut href = base_prefix.to_string();
        for (i, part) in parts.iter().enumerate() {
            href.push('/');
            href.push_str(&percent_encode_path(part));
            if i == parts.len() - 1 {
                breadcrumbs.push_str(&format!(
                    r#" / <span class="current">{}</span>"#,
                    html_escape(part)
                ));
            } else {
                breadcrumbs.push_str(&format!(
                    r#" / <a href="{}">{}</a>"#,
                    html_escape(&format!("{}/", href)),
                    html_escape(part)
                ));
            }
        }
    }

    // Separate dirs and files, sort by name
    let mut dirs: Vec<&crate::drive::QuarkFile> = files.iter().filter(|f| f.dir).collect();
    let mut regular_files: Vec<&crate::drive::QuarkFile> = files.iter().filter(|f| f.file).collect();
    dirs.sort_by_key(|a| a.file_name.to_lowercase());
    regular_files.sort_by_key(|a| a.file_name.to_lowercase());

    let mut rows = String::new();

    // Parent directory link
    if rel_display != "/" {
        rows.push_str(r#"<tr class="parent"><td class="icon">📁</td><td class="name"><a href="../">..</a></td><td class="size">-</td><td class="date">-</td></tr>"#);
    }

    for dir in &dirs {
        let name = html_escape(&dir.file_name);
        let href = format!("{}{}/", req_path_normalized, percent_encode_path(&dir.file_name));
        let date = format_timestamp(dir.updated_at);
        rows.push_str(&format!(
            r#"<tr class="dir"><td class="icon">📁</td><td class="name"><a href="{}">{}</a></td><td class="size">-</td><td class="date">{}</td></tr>"#,
            html_escape(&href), name, date
        ));
    }

    for file in &regular_files {
        let name = html_escape(&file.file_name);
        let href = format!("{}{}", req_path_normalized, percent_encode_path(&file.file_name));
        let size = format_size(file.size);
        let date = format_timestamp(file.updated_at);
        let icon = file_icon(&file.file_name);
        rows.push_str(&format!(
            r#"<tr class="file"><td class="icon">{}</td><td class="name"><a href="{}">{}</a></td><td class="size">{}</td><td class="date">{}</td></tr>"#,
            icon, html_escape(&href), name, size, date
        ));
    }

    let total = dirs.len() + regular_files.len();

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>QuarkDrive - {title}</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%232563eb'/%3E%3Ctext x='32' y='40' font-family='Arial,Helvetica,sans-serif' font-size='26' font-weight='bold' fill='white' text-anchor='middle'%3EQW%3C/text%3E%3C/svg%3E">
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; background: #f5f5f5; color: #333; line-height: 1.6; }}
.container {{ max-width: 960px; margin: 0 auto; padding: 20px; }}
.header {{ background: #fff; border-radius: 8px; padding: 16px 24px; margin-bottom: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
.header h1 {{ font-size: 18px; font-weight: 600; color: #1a1a1a; margin-bottom: 8px; }}
.breadcrumb {{ font-size: 14px; color: #666; }}
.breadcrumb a {{ color: #2563eb; text-decoration: none; }}
.breadcrumb a:hover {{ text-decoration: underline; }}
.breadcrumb .current {{ color: #333; font-weight: 500; }}
.toolbar {{ display: flex; gap: 10px; margin-top: 12px; align-items: center; }}
#filter {{ flex: 1; min-width: 0; padding: 6px 10px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 13px; outline: none; }}
#filter:focus {{ border-color: #2563eb; }}
.btn-refresh {{ padding: 6px 12px; border: 1px solid #d1d5db; border-radius: 6px; font-size: 13px; color: #374151; text-decoration: none; white-space: nowrap; background: #fff; }}
.btn-refresh:hover {{ background: #f3f4f6; border-color: #9ca3af; }}
.content {{ background: #fff; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); overflow: hidden; }}
table {{ width: 100%; border-collapse: collapse; }}
thead {{ background: #fafafa; }}
th {{ text-align: left; padding: 12px 16px; font-size: 13px; font-weight: 600; color: #666; border-bottom: 1px solid #eee; }}
td {{ padding: 10px 16px; border-bottom: 1px solid #f0f0f0; font-size: 14px; }}
tr:hover {{ background: #f8fafc; }}
tr.parent:hover {{ background: #f0f7ff; }}
tr.dir:hover {{ background: #f0f7ff; }}
.icon {{ width: 32px; text-align: center; }}
.name {{ word-break: break-all; }}
.name a {{ color: #1a1a1a; text-decoration: none; }}
.name a:hover {{ color: #2563eb; text-decoration: underline; }}
.dir .name a {{ font-weight: 500; }}
.size {{ width: 100px; text-align: right; color: #888; white-space: nowrap; }}
.date {{ width: 160px; color: #888; white-space: nowrap; }}
.footer {{ text-align: center; padding: 16px; font-size: 12px; color: #aaa; }}
.footer a {{ color: #aaa; text-decoration: none; }}
.footer a:hover {{ color: #2563eb; text-decoration: underline; }}
@media (max-width: 640px) {{
  .container {{ padding: 10px; }}
  .date {{ display: none; }}
  th:last-child {{ display: none; }}
  .size {{ width: 80px; }}
}}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1><a href="https://github.com/chenqimiao/quarkdrive-webdav" target="_blank" style="color:inherit;text-decoration:none;">QuarkDrive WebDAV</a></h1>
    <div class="breadcrumb">{breadcrumbs}</div>
    <div class="toolbar">
      <input id="filter" type="search" placeholder="筛选当前目录..." autocomplete="off">
      <a class="btn-refresh" href="{refresh_href}">🔄 刷新目录</a>
    </div>
  </div>
  <div class="content">
    <table>
      <thead><tr><th class="icon"></th><th>名称</th><th class="size">大小</th><th class="date">修改时间</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
  <div class="footer"><span id="item-count">{total} 个项目</span> · <a href="{qr_href}">扫码更新 Cookie</a> · <a href="https://github.com/chenqimiao/quarkdrive-webdav" target="_blank">GitHub</a></div>
</div>
<script>
(() => {{
  const input = document.getElementById('filter');
  const countEl = document.getElementById('item-count');
  const rows = Array.from(document.querySelectorAll('tbody tr.dir, tbody tr.file'));
  if (!input || !countEl) return;
  input.addEventListener('input', () => {{
    const q = input.value.trim().toLowerCase();
    let shown = 0;
    for (const tr of rows) {{
      const name = tr.querySelector('.name')?.textContent?.toLowerCase() || '';
      const match = !q || name.includes(q);
      tr.style.display = match ? '' : 'none';
      if (match) shown++;
    }}
    countEl.textContent = shown + ' 个项目';
  }});
}})();
</script>
</body>
</html>"#,
        title = html_escape(&display_path),
        breadcrumbs = breadcrumbs,
        refresh_href = html_escape(&format!("{}?refresh=1", req_path_normalized)),
        rows = rows,
        total = total,
        qr_href = html_escape(&format!("{}/_qr", base_prefix)),
    )
}

fn percent_encode_path(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

fn file_icon(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_lowercase();
    match ext.as_str() {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "svg" | "ico" => "🖼️",
        "mp4" | "avi" | "mkv" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "ts" => "🎬",
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "wma" | "m4a" => "🎵",
        "pdf" => "📕",
        "doc" | "docx" => "📝",
        "xls" | "xlsx" => "📊",
        "ppt" | "pptx" => "📎",
        "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" => "📦",
        "txt" | "md" | "log" | "csv" => "📄",
        "exe" | "msi" | "dmg" | "app" | "deb" | "rpm" => "⚙️",
        "html" | "css" | "js" | "json" | "xml" | "yaml" | "yml" | "toml" => "💻",
        "rs" | "py" | "java" | "c" | "cpp" | "go" | "rb" | "php" | "sh" => "💻",
        _ => "📄",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- format_size tests ---

    #[test]
    fn test_format_size_bytes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(1), "1 B");
        assert_eq!(format_size(1023), "1023 B");
    }

    #[test]
    fn test_format_size_kb() {
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1536), "1.5 KB");
    }

    #[test]
    fn test_format_size_mb() {
        assert_eq!(format_size(1024 * 1024), "1.0 MB");
        assert_eq!(format_size(1024 * 1024 * 5), "5.0 MB");
    }

    #[test]
    fn test_format_size_gb() {
        assert_eq!(format_size(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn test_format_size_tb() {
        assert_eq!(format_size(1024u64 * 1024 * 1024 * 1024), "1.0 TB");
        assert_eq!(format_size(1024u64 * 1024 * 1024 * 1024 * 3), "3.0 TB");
    }

    // --- format_timestamp tests ---

    #[test]
    fn test_format_timestamp_normal() {
        // 2024-01-01 08:00 CST = 2024-01-01 00:00 UTC = 1704067200000 ms
        let result = format_timestamp(1704067200000);
        assert_eq!(result, "2024-01-01 08:00");
    }

    #[test]
    fn test_format_timestamp_zero() {
        // 0 ms => 1970-01-01 08:00 CST
        let result = format_timestamp(0);
        assert_eq!(result, "1970-01-01 08:00");
    }

    // --- html_escape tests ---

    #[test]
    fn test_html_escape_all_entities() {
        assert_eq!(html_escape("&<>\"'"), "&amp;&lt;&gt;&quot;&#x27;");
    }

    #[test]
    fn test_html_escape_empty() {
        assert_eq!(html_escape(""), "");
    }

    #[test]
    fn test_html_escape_no_special() {
        assert_eq!(html_escape("hello world"), "hello world");
    }

    #[test]
    fn test_html_escape_mixed() {
        assert_eq!(
            html_escape("a & b < c > d"),
            "a &amp; b &lt; c &gt; d"
        );
    }

    // --- file_icon tests ---

    #[test]
    fn test_file_icon_image() {
        assert_eq!(file_icon("photo.jpg"), "🖼️");
        assert_eq!(file_icon("photo.PNG"), "🖼️");
        assert_eq!(file_icon("photo.Jpeg"), "🖼️");
    }

    #[test]
    fn test_file_icon_video() {
        assert_eq!(file_icon("movie.mp4"), "🎬");
        assert_eq!(file_icon("movie.MKV"), "🎬");
    }

    #[test]
    fn test_file_icon_audio() {
        assert_eq!(file_icon("song.mp3"), "🎵");
        assert_eq!(file_icon("song.FLAC"), "🎵");
    }

    #[test]
    fn test_file_icon_document() {
        assert_eq!(file_icon("report.pdf"), "📕");
        assert_eq!(file_icon("report.doc"), "📝");
        assert_eq!(file_icon("data.xlsx"), "📊");
        assert_eq!(file_icon("slides.pptx"), "📎");
    }

    #[test]
    fn test_file_icon_archive() {
        assert_eq!(file_icon("archive.zip"), "📦");
        assert_eq!(file_icon("archive.tar"), "📦");
    }

    #[test]
    fn test_file_icon_code() {
        assert_eq!(file_icon("main.rs"), "💻");
        assert_eq!(file_icon("app.js"), "💻");
        assert_eq!(file_icon("config.yaml"), "💻");
    }

    #[test]
    fn test_file_icon_unknown() {
        assert_eq!(file_icon("file.xyz"), "📄");
        assert_eq!(file_icon("noext"), "📄");
    }

    // --- percent_encode_path / percent_decode tests ---

    #[test]
    fn test_percent_encode_path_chinese() {
        let encoded = percent_encode_path("你好");
        assert!(!encoded.contains("你"));
        let decoded = percent_decode(&encoded);
        assert_eq!(decoded, "你好");
    }

    #[test]
    fn test_percent_encode_path_special_chars() {
        let encoded = percent_encode_path("file name (1).txt");
        assert!(!encoded.contains(' '));
        let decoded = percent_decode(&encoded);
        assert_eq!(decoded, "file name (1).txt");
    }

    #[test]
    fn test_percent_decode_empty() {
        assert_eq!(percent_decode(""), "");
    }

    #[test]
    fn test_percent_encode_roundtrip() {
        let original = "测试文件 & 文档.pdf";
        let encoded = percent_encode_path(original);
        let decoded = percent_decode(&encoded);
        assert_eq!(decoded, original);
    }

    // --- render_directory_html tests ---

    #[test]
    fn test_render_directory_html_root_empty() {
        let files: Vec<crate::drive::QuarkFile> = vec![];
        let html = render_directory_html("/", &files);
        assert!(html.contains("QuarkDrive"));
        assert!(html.contains("0 个项目"));
        // root should not have parent link
        assert!(!html.contains("href=\"../\""));
    }

    #[test]
    fn test_render_directory_html_with_files() {
        let files = vec![
            crate::drive::QuarkFile {
                fid: "1".to_string(),
                file_name: "子目录".to_string(),
                pdir_fid: "0".to_string(),
                size: 0,
                format_type: "".to_string(),
                status: 1,
                created_at: 1704067200000,
                updated_at: 1704067200000,
                dir: true,
                file: false,
                download_url: None,
                content_hash: None,
                parent_path: None,
            },
            crate::drive::QuarkFile {
                fid: "2".to_string(),
                file_name: "test.txt".to_string(),
                pdir_fid: "0".to_string(),
                size: 1024,
                format_type: "text/plain".to_string(),
                status: 1,
                created_at: 1704067200000,
                updated_at: 1704067200000,
                dir: false,
                file: true,
                download_url: None,
                content_hash: None,
                parent_path: None,
            },
        ];
        let html = render_directory_html("/docs", &files);
        assert!(html.contains("2 个项目"));
        // subdirectory should have parent link
        assert!(html.contains("href=\"../\""));
        // should contain the directory and file names
        assert!(html.contains("子目录"));
        assert!(html.contains("test.txt"));
        // file size should be formatted
        assert!(html.contains("1.0 KB"));
    }

    #[test]
    fn test_render_directory_html_sorting() {
        let files = vec![
            crate::drive::QuarkFile {
                fid: "1".to_string(),
                file_name: "b.txt".to_string(),
                pdir_fid: "0".to_string(),
                size: 100,
                format_type: "text/plain".to_string(),
                status: 1,
                created_at: 0,
                updated_at: 0,
                dir: false,
                file: true,
                download_url: None,
                content_hash: None,
                parent_path: None,
            },
            crate::drive::QuarkFile {
                fid: "2".to_string(),
                file_name: "a.txt".to_string(),
                pdir_fid: "0".to_string(),
                size: 200,
                format_type: "text/plain".to_string(),
                status: 1,
                created_at: 0,
                updated_at: 0,
                dir: false,
                file: true,
                download_url: None,
                content_hash: None,
                parent_path: None,
            },
        ];
        let html = render_directory_html("/", &files);
        let pos_a = html.find("a.txt").unwrap();
        let pos_b = html.find("b.txt").unwrap();
        // a.txt should come before b.txt (sorted alphabetically)
        assert!(pos_a < pos_b);
    }

    #[test]
    fn test_render_directory_html_with_strip_prefix() {
        let files = vec![];
        let root_html =
            render_directory_html_with_prefix("/dav-secret/", Some("/dav-secret"), &files);
        assert!(root_html.contains(r#"<a href="/dav-secret/">根目录</a>"#));
        assert!(!root_html.contains(r#"href="../""#));

        let sub_html =
            render_directory_html_with_prefix("/dav-secret/movies/4k", Some("/dav-secret"), &files);
        assert!(sub_html.contains(r#"<a href="/dav-secret/">根目录</a>"#));
        assert!(sub_html.contains(r#"<a href="/dav-secret/movies/">movies</a>"#));
        assert!(sub_html.contains(r#"<span class="current">4k</span>"#));
        assert!(sub_html.contains(r#"href="../""#));
        assert!(sub_html.contains(r#"id="filter""#));
        assert!(sub_html.contains(r#"?refresh=1"#));
    }

    // --- compute_fs_path tests ---

    fn create_test_webdav(root: &str, strip_prefix: Option<&str>) -> QuarkDriveWebDav {
        use std::sync::Arc;
        use dashmap::DashMap;
        let cookie = Arc::new(DashMap::new());
        cookie.insert("test".to_string(), "value".to_string());
        let config = crate::drive::DriveConfig {
            api_base_url: "https://drive.quark.cn".to_string(),
            cookie,
            cookie_file: None,
        };
        let drive = crate::drive::QuarkDrive::new(config).unwrap();
        let fs = crate::vfs::QuarkDriveFileSystem::new(drive, root.to_string(), 100, 60).unwrap();
        let handler = DavHandler::builder()
            .filesystem(Box::new(fs.clone()))
            .build_handler();
        QuarkDriveWebDav {
            auth_user: None,
            auth_password: None,
            handler,
            fs,
            strip_prefix: strip_prefix.map(|s| s.to_string()),
            qr_sessions: Arc::new(DashMap::new()),
            access_log_deduper: RangeLogDeduper::new(std::time::Duration::from_secs(600)),
            remote_addr: None,
        }
    }

    #[test]
    fn test_compute_fs_path_root() {
        let webdav = create_test_webdav("/", None);
        assert_eq!(webdav.compute_fs_path("/"), std::path::PathBuf::from("/"));
    }

    #[test]
    fn test_compute_fs_path_simple_file() {
        let webdav = create_test_webdav("/", None);
        assert_eq!(webdav.compute_fs_path("/test.txt"), std::path::PathBuf::from("/test.txt"));
    }

    #[test]
    fn test_compute_fs_path_nested() {
        let webdav = create_test_webdav("/", None);
        assert_eq!(
            webdav.compute_fs_path("/docs/report.pdf"),
            std::path::PathBuf::from("/docs/report.pdf")
        );
    }

    #[test]
    fn test_compute_fs_path_with_strip_prefix() {
        let webdav = create_test_webdav("/", Some("/dav"));
        // "/dav/test.txt" after stripping "/dav" → "/test.txt"
        assert_eq!(
            webdav.compute_fs_path("/dav/test.txt"),
            std::path::PathBuf::from("/test.txt")
        );
    }

    #[test]
    fn test_compute_fs_path_strip_prefix_root() {
        let webdav = create_test_webdav("/", Some("/dav"));
        assert_eq!(webdav.compute_fs_path("/dav/"), std::path::PathBuf::from("/"));
        assert_eq!(webdav.compute_fs_path("/dav"), std::path::PathBuf::from("/"));
    }

    #[test]
    fn test_compute_fs_path_with_custom_root() {
        let webdav = create_test_webdav("/myroot", None);
        assert_eq!(webdav.compute_fs_path("/"), std::path::PathBuf::from("/myroot"));
        assert_eq!(
            webdav.compute_fs_path("/test.txt"),
            std::path::PathBuf::from("/myroot/test.txt")
        );
    }

    #[test]
    fn test_compute_fs_path_trailing_slash() {
        let webdav = create_test_webdav("/", None);
        assert_eq!(
            webdav.compute_fs_path("/docs/"),
            std::path::PathBuf::from("/docs")
        );
    }

    #[test]
    fn test_compute_fs_path_percent_encoded() {
        let webdav = create_test_webdav("/", None);
        // "%E6%B5%8B%E8%AF%95" is percent-encoded "测试"
        let path = webdav.compute_fs_path("/%E6%B5%8B%E8%AF%95.txt");
        assert_eq!(path, std::path::PathBuf::from("/测试.txt"));
    }

    #[test]
    fn test_compute_fs_path_custom_root_and_prefix() {
        let webdav = create_test_webdav("/myroot", Some("/dav"));
        assert_eq!(
            webdav.compute_fs_path("/dav/file.txt"),
            std::path::PathBuf::from("/myroot/file.txt")
        );
    }

    // --- Digest header tests ---

    #[test]
    fn test_digest_hex_md5_to_base64() {
        use base64::Engine;
        // API normally returns hex MD5; we convert to base64 per RFC 3230
        let hex_md5 = "d41d8cd98f00b204e9800998ecf8427e"; // MD5 of empty string
        let md5_bytes = hex::decode(hex_md5).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&md5_bytes);
        assert_eq!(b64, "1B2M2Y8AsgTpgAmY7PhCfg==");
        let header_value = format!("md5={}", b64);
        assert!(hyper::header::HeaderValue::from_str(&header_value).is_ok());
    }

    #[test]
    fn test_digest_hex_md5_hello_world() {
        use base64::Engine;
        let hex_md5 = "5eb63bbbe01eeed093cb22bb8f5acdc3"; // MD5 of "hello world"
        let md5_bytes = hex::decode(hex_md5).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&md5_bytes);
        // Verify round-trip
        let decoded = base64::engine::general_purpose::STANDARD.decode(&b64).unwrap();
        assert_eq!(hex::encode(&decoded), hex_md5);
    }

    #[test]
    fn test_digest_fallback_already_base64() {
        // If hex::decode fails, the value is used as-is (base64 fallback)
        let already_b64 = "XrY7u+Ae7tCTyyK7j1rNww==";
        assert!(hex::decode(already_b64).is_err()); // not valid hex
        let header_value = format!("md5={}", already_b64);
        assert!(hyper::header::HeaderValue::from_str(&header_value).is_ok());
    }

    #[test]
    fn test_digest_header_format() {
        use base64::Engine;
        let hex_md5 = "d3bdad63084cd4dc4e7120ec48a11082"; // real file MD5
        let md5_bytes = hex::decode(hex_md5).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&md5_bytes);
        let header_value = format!("md5={}", b64);
        assert!(hyper::header::HeaderValue::from_str(&header_value).is_ok());
        assert!(header_value.starts_with("md5="));
    }

    // --- Want-Digest header parsing ---

    #[test]
    fn test_want_digest_contains_md5() {
        let val = "md5";
        assert!(val.to_lowercase().contains("md5"));
    }

    #[test]
    fn test_want_digest_contains_md5_mixed_case() {
        let val = "MD5;q=1, SHA-256;q=0.5";
        assert!(val.to_lowercase().contains("md5"));
    }

    #[test]
    fn test_want_digest_no_md5() {
        let val = "sha-256, sha-512";
        assert!(!val.to_lowercase().contains("md5"));
    }

    #[test]
    fn test_want_digest_logic() {
        // Simulate the Want-Digest decision logic from webdav.rs
        fn should_add_digest(want_digest: &Option<String>) -> bool {
            match want_digest {
                Some(val) => val.to_lowercase().contains("md5"),
                None => true, // No header = add by default
            }
        }

        assert!(should_add_digest(&None));
        assert!(should_add_digest(&Some("md5".to_string())));
        assert!(should_add_digest(&Some("MD5;q=1, SHA-256".to_string())));
        assert!(!should_add_digest(&Some("sha-256".to_string())));
        assert!(!should_add_digest(&Some("sha-512".to_string())));
    }

    #[test]
    fn test_matches_strip_prefix() {
        assert!(matches_strip_prefix("/", None));
        assert!(matches_strip_prefix("/movies", Some("/")));
        assert!(matches_strip_prefix("/dav-secret", Some("/dav-secret")));
        assert!(matches_strip_prefix("/dav-secret/", Some("/dav-secret")));
        assert!(matches_strip_prefix("/dav-secret/movies", Some("/dav-secret")));
        assert!(!matches_strip_prefix("/", Some("/dav-secret")));
        assert!(!matches_strip_prefix("/dav-secret2", Some("/dav-secret")));
    }

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secres"));
        assert!(!constant_time_eq(b"secret", b"secret1"));
    }

    #[test]
    fn test_qr_subpath_respects_strip_prefix() {
        assert_eq!(qr_subpath("/_qr", None), Some(""));
        assert_eq!(qr_subpath("/_qr/", None), Some(""));
        assert_eq!(qr_subpath("/_qr/status", None), Some("status"));
        assert_eq!(qr_subpath("/_qr/generate", None), Some("generate"));
        assert_eq!(qr_subpath("/_qr/poll", None), Some("poll"));
        assert_eq!(qr_subpath("/_qr/other", None), None);

        // With strip_prefix enabled, root /_qr must NOT bypass the prefix
        assert_eq!(qr_subpath("/_qr", Some("/dav-secret")), None);
        assert_eq!(qr_subpath("/dav-secret/_qr", Some("/dav-secret")), Some(""));
        assert_eq!(
            qr_subpath("/dav-secret/_qr/poll", Some("/dav-secret")),
            Some("poll")
        );
    }

    #[test]
    fn test_is_benign_connection_error() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::UnexpectedEof,
        ] {
            let err = io::Error::from(kind);
            assert!(is_benign_connection_error(&err), "expected benign: {kind:?}");
        }
        for kind in [io::ErrorKind::InvalidData, io::ErrorKind::PermissionDenied] {
            let err = io::Error::from(kind);
            assert!(
                !is_benign_connection_error(&err),
                "expected non-benign: {kind:?}"
            );
        }
    }

    #[test]
    fn test_prune_expired_qr_sessions() {
        let sessions = DashMap::new();
        let fresh_ts = std::time::Instant::now();
        let expired_ts = fresh_ts
            .checked_sub(std::time::Duration::from_secs(600))
            .unwrap();
        sessions.insert("fresh".to_string(), ("req1".to_string(), fresh_ts));
        sessions.insert("expired".to_string(), ("req2".to_string(), expired_ts));

        prune_expired_qr_sessions(&sessions, QR_SESSION_TTL);

        assert!(sessions.contains_key("fresh"));
        assert!(!sessions.contains_key("expired"));
    }

    #[test]
    fn test_resolve_client_ip() {
        let loopback: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let public: SocketAddr = "203.0.113.8:54321".parse().unwrap();

        let mut xff_headers = hyper::HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            hyper::header::HeaderValue::from_static("203.0.113.5, 10.0.0.1"),
        );
        assert_eq!(
            resolve_client_ip(Some(loopback), &xff_headers),
            "203.0.113.5"
        );

        let mut xri_headers = hyper::HeaderMap::new();
        xri_headers.insert(
            "x-real-ip",
            hyper::header::HeaderValue::from_static("198.51.100.9"),
        );
        assert_eq!(
            resolve_client_ip(Some(loopback), &xri_headers),
            "198.51.100.9"
        );

        let empty_headers = hyper::HeaderMap::new();
        assert_eq!(resolve_client_ip(Some(loopback), &empty_headers), "127.0.0.1");

        let mut spoof_headers = hyper::HeaderMap::new();
        spoof_headers.insert(
            "x-forwarded-for",
            hyper::header::HeaderValue::from_static("1.2.3.4"),
        );
        assert_eq!(
            resolve_client_ip(Some(public), &spoof_headers),
            "203.0.113.8"
        );

        assert_eq!(resolve_client_ip(None, &empty_headers), "-");
    }

    #[test]
    fn test_is_dedupable_range_access() {
        use hyper::StatusCode;
        assert!(is_dedupable_range_access(
            &Method::GET,
            StatusCode::PARTIAL_CONTENT,
            Some("bytes=0-1023")
        ));
        assert!(is_dedupable_range_access(
            &Method::GET,
            StatusCode::PARTIAL_CONTENT,
            None
        ));
        assert!(is_dedupable_range_access(
            &Method::GET,
            StatusCode::OK,
            Some("bytes=0-1023")
        ));

        assert!(!is_dedupable_range_access(&Method::GET, StatusCode::OK, None));
        for status in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
            StatusCode::RANGE_NOT_SATISFIABLE,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert!(
                !is_dedupable_range_access(&Method::GET, status, Some("bytes=0-1023")),
                "status {status} should not be deduplicated"
            );
        }
        for method in [
            Method::HEAD,
            Method::PUT,
            Method::from_bytes(b"PROPFIND").unwrap(),
        ] {
            assert!(
                !is_dedupable_range_access(
                    &method,
                    StatusCode::PARTIAL_CONTENT,
                    Some("bytes=0-1023")
                ),
                "method {method} should not be deduplicated"
            );
        }
    }

    #[test]
    fn test_range_log_deduper_window_and_suppression() {
        let deduper = RangeLogDeduper::new(std::time::Duration::from_secs(600));
        let t0 = std::time::Instant::now();

        assert_eq!(
            deduper.check_at("1.2.3.4", "alice", "/movie.mkv", t0),
            RangeLogDecision::Emit { suppressed: 0 }
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(10)
            ),
            RangeLogDecision::Suppress
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(599)
            ),
            RangeLogDecision::Suppress
        );

        // Different ip, user, or path are tracked independently
        assert_eq!(
            deduper.check_at(
                "5.6.7.8",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(20)
            ),
            RangeLogDecision::Emit { suppressed: 0 }
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "bob",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(20)
            ),
            RangeLogDecision::Emit { suppressed: 0 }
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/other.mkv",
                t0 + std::time::Duration::from_secs(20)
            ),
            RangeLogDecision::Emit { suppressed: 0 }
        );

        // At t0 + 600s, emit with suppressed count = 2 and reset
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(600)
            ),
            RangeLogDecision::Emit { suppressed: 2 }
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(700)
            ),
            RangeLogDecision::Suppress
        );
        assert_eq!(
            deduper.check_at(
                "1.2.3.4",
                "alice",
                "/movie.mkv",
                t0 + std::time::Duration::from_secs(1200)
            ),
            RangeLogDecision::Emit { suppressed: 1 }
        );
    }

    #[test]
    fn test_range_log_deduper_zero_window_disables_dedup() {
        let deduper = RangeLogDeduper::new(std::time::Duration::ZERO);
        let t0 = std::time::Instant::now();
        assert_eq!(
            deduper.check_at("1.2.3.4", "-", "/movie.mkv", t0),
            RangeLogDecision::Emit { suppressed: 0 }
        );
        assert_eq!(
            deduper.check_at("1.2.3.4", "-", "/movie.mkv", t0),
            RangeLogDecision::Emit { suppressed: 0 }
        );
        assert!(deduper.entries.is_empty());
    }

    #[test]
    fn test_range_log_deduper_prunes_expired_entries() {
        let deduper = RangeLogDeduper::new(std::time::Duration::from_secs(600));
        let t0 = std::time::Instant::now();
        deduper.check_at("1.1.1.1", "-", "/old.mkv", t0);
        deduper.check_at(
            "2.2.2.2",
            "-",
            "/fresh.mkv",
            t0 + std::time::Duration::from_secs(500),
        );

        deduper.prune_at(t0 + std::time::Duration::from_secs(600));

        assert!(
            !deduper
                .entries
                .contains_key(&("1.1.1.1".to_string(), "-".to_string(), "/old.mkv".to_string()))
        );
        assert!(
            deduper
                .entries
                .contains_key(&("2.2.2.2".to_string(), "-".to_string(), "/fresh.mkv".to_string()))
        );
    }
}

impl Service<Request<hyper::body::Incoming>> for QuarkDriveWebDav {
    type Response = Response<Body>;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, req: Request<hyper::body::Incoming>) -> Self::Future {
        let started = std::time::Instant::now();
        let dav_server = self.handler.clone();
        let auth_user = self.auth_user.clone();
        let auth_pwd = self.auth_password.clone();
        let is_browser = Self::is_browser_request(&req);
        let req_path = req.uri().path().to_string();
        let decoded_path = percent_decode(&req_path);
        let force_refresh = req
            .uri()
            .query()
            .is_some_and(|q| q.split('&').any(|kv| kv == "refresh=1" || kv == "refresh=true"));
        let req_method = req.method().clone();
        let client_ip = resolve_client_ip(self.remote_addr, req.headers());
        let req_range = req
            .headers()
            .get("range")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let want_digest = req
            .headers()
            .get("want-digest")
            .and_then(|v| v.to_str().ok().map(|s| s.to_string()));
        let browser_handler = self.clone();

        Box::pin(async move {
            let (resp, logged_user): (Response<Body>, Option<String>) = async {
                // 全局 Basic Auth：覆盖 WebDAV、浏览器目录页以及 /_qr 全部扫码接口
                let principal = if let (Some(auth_user_val), Some(auth_pwd_val)) =
                    (auth_user, auth_pwd)
                {
                    match req.headers().typed_get::<Authorization<Basic>>() {
                        Some(Authorization(basic))
                            if constant_time_eq(
                                basic.username().as_bytes(),
                                auth_user_val.as_bytes(),
                            ) && constant_time_eq(
                                basic.password().as_bytes(),
                                auth_pwd_val.as_bytes(),
                            ) =>
                        {
                            Some(basic.username().to_string())
                        }
                        _ => {
                            let resp = Response::builder()
                                .status(401)
                                .header(
                                    "WWW-Authenticate",
                                    "Basic realm=\"quarkdrive-webdav\", charset=\"UTF-8\"",
                                )
                                .header("Cache-Control", "no-store")
                                .body(Body::from("Authentication required"))
                                .unwrap();
                            return (resp, None);
                        }
                    }
                } else {
                    None
                };

                if let Some(subpath) =
                    qr_subpath(&req_path, browser_handler.strip_prefix.as_deref())
                {
                    let resp = browser_handler
                        .handle_qr_request(&req_method, subpath, req.into_body())
                        .await;
                    return (resp, principal);
                }

                if is_browser
                    && let Some(resp) = browser_handler
                        .handle_browser_request(&req_path, force_refresh)
                        .await
                {
                    return (resp, principal);
                }

                let logged_user = principal.clone();
                let mut resp = if let Some(user) = principal {
                    let config = DavConfig::new().principal(user);
                    dav_server.handle_with(config, req).await
                } else {
                    dav_server.handle(req).await
                };

                // RFC 3230: Add Digest header for GET 200 responses
                if req_method == Method::GET && resp.status() == hyper::StatusCode::OK {
                    let should_add = match &want_digest {
                        Some(val) => val.to_lowercase().contains("md5"),
                        None => true,
                    };
                    if should_add {
                        let fs_path = browser_handler.compute_fs_path(&req_path);
                        if let Some(md5_val) =
                            browser_handler.fs.get_file_md5_for_path(&fs_path).await
                        {
                            // API normally returns hex MD5; convert to base64 per RFC 3230
                            let b64 = if let Ok(md5_bytes) = hex::decode(&md5_val) {
                                use base64::Engine;
                                base64::engine::general_purpose::STANDARD.encode(&md5_bytes)
                            } else {
                                // Already base64 or other format, use as-is
                                md5_val
                            };
                            if let Ok(val) =
                                hyper::header::HeaderValue::from_str(&format!("md5={}", b64))
                            {
                                resp.headers_mut().insert("digest", val);
                            }
                        }
                    }
                }

                (resp, logged_user)
            }
            .await;

            log_access(
                &browser_handler.access_log_deduper,
                &AccessLogRecord {
                    ip: &client_ip,
                    user: logged_user.as_deref(),
                    method: &req_method,
                    decoded_path: &decoded_path,
                    range: req_range.as_deref(),
                    status: resp.status(),
                    elapsed_ms: started.elapsed().as_millis(),
                },
            );

            Ok(resp)
        })
    }
}

#[derive(Clone)]
pub struct MakeSvc {
    pub auth_user: Option<String>,
    pub auth_password: Option<String>,
    pub handler: DavHandler,
    pub fs: QuarkDriveFileSystem,
    pub strip_prefix: Option<String>,
    pub qr_sessions: QrSessionStore,
    pub access_log_deduper: RangeLogDeduper,
}

impl Service<Option<SocketAddr>> for MakeSvc {
    type Response = QuarkDriveWebDav;
    type Error = hyper::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn call(&self, remote_addr: Option<SocketAddr>) -> Self::Future {
        let auth_user = self.auth_user.clone();
        let auth_password = self.auth_password.clone();
        let handler = self.handler.clone();
        let fs = self.fs.clone();
        let strip_prefix = self.strip_prefix.clone();
        let qr_sessions = self.qr_sessions.clone();
        let access_log_deduper = self.access_log_deduper.clone();

        Box::pin(async move {
            Ok(QuarkDriveWebDav {
                auth_user,
                auth_password,
                handler,
                fs,
                strip_prefix,
                qr_sessions,
                access_log_deduper,
                remote_addr,
            })
        })
    }
}
