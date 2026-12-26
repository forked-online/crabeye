//! A fake Docker Engine: axum on a `UnixListener` in a temp dir. Every request
//! outside the allowlist is recorded in `unexpected` and answered 404.

#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::stream::{self, StreamExt};
use tokio::sync::broadcast;

#[derive(Debug, Clone)]
pub struct FakeContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub labels: HashMap<String, String>,
    /// (private, public, ip, type)
    pub ports: Vec<(u16, Option<u16>, Option<String>, String)>,
    pub pid: u32,
    pub restart_count: u32,
    pub health: Option<String>,
    /// (stderr, text)
    pub logs: Vec<(bool, String)>,
    /// Extra `Names` the Engine lists BEFORE the container's own name (legacy
    /// link names like `/web/db`), as `GET /containers/json` may order them.
    pub aliases: Vec<String>,
}

pub fn hex_id(n: u8) -> String {
    format!("{:02x}", n).repeat(32)
}

pub fn container(n: u8, name: &str, state: &str) -> FakeContainer {
    FakeContainer {
        id: hex_id(n),
        name: name.into(),
        image: format!("{name}:latest"),
        state: state.into(),
        labels: HashMap::new(),
        ports: Vec::new(),
        pid: if state == "running" { 3000 + u32::from(n) } else { 0 },
        restart_count: 0,
        health: None,
        logs: Vec::new(),
        aliases: Vec::new(),
    }
}

pub fn in_stack(mut c: FakeContainer, project: &str, service: &str) -> FakeContainer {
    c.labels
        .insert("com.docker.compose.project".into(), project.into());
    c.labels
        .insert("com.docker.compose.service".into(), service.into());
    c
}

#[derive(Default)]
pub struct DockerState {
    pub containers: Vec<FakeContainer>,
    /// `verb:begin:name` / `verb:end:name` for start/stop/restart, in order.
    pub calls: Vec<String>,
    /// Requests outside the allowlist (method + path).
    pub unexpected: Vec<String>,
    /// HTTP status to answer for `verb:name` instead of acting.
    pub scripted: HashMap<String, u16>,
    pub action_delay_ms: u64,
    /// Every request path seen (method + path + query).
    pub seen: Vec<String>,
    /// Newest API minor version (`1.<n>`) this Engine speaks, like an older
    /// daemon: `/_ping` and `/version` say so, and a `/v1.<m>/...` request
    /// with `m > n` gets 400 "client version ... is too new". `None` = any.
    pub max_api_minor: Option<u32>,
}

#[derive(Clone)]
pub struct FakeDocker {
    pub socket: PathBuf,
    pub state: Arc<Mutex<DockerState>>,
    pub events: broadcast::Sender<String>,
    _dir: Arc<tempfile::TempDir>,
}

#[derive(Clone)]
struct App {
    state: Arc<Mutex<DockerState>>,
    events: broadcast::Sender<String>,
}

fn json(v: serde_json::Value) -> Response {
    (StatusCode::OK, [("content-type", "application/json")], v.to_string()).into_response()
}

fn not_found(what: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        [("content-type", "application/json")],
        serde_json::json!({ "message": format!("No such container: {what}") }).to_string(),
    )
        .into_response()
}

fn list_row(c: &FakeContainer) -> serde_json::Value {
    serde_json::json!({
        "Id": c.id,
        "Names": c.aliases.iter().cloned().chain(std::iter::once(format!("/{}", c.name))).collect::<Vec<_>>(),
        "Image": c.image,
        "State": c.state,
        "Status": if c.state == "running" { "Up 5 minutes".to_string() } else { "Exited (0) 1 minute ago".to_string() },
        "Created": 1_766_620_800i64,
        "Labels": c.labels,
        "Ports": c.ports.iter().map(|(private, public, ip, typ)| {
            let mut p = serde_json::json!({ "PrivatePort": private, "Type": typ });
            if let Some(public) = public { p["PublicPort"] = serde_json::json!(public); }
            if let Some(ip) = ip { p["IP"] = serde_json::json!(ip); }
            p
        }).collect::<Vec<_>>(),
    })
}

fn inspect_doc(c: &FakeContainer) -> serde_json::Value {
    let mut state = serde_json::json!({
        "Status": c.state,
        "Running": c.state == "running",
        "Pid": if c.state == "running" { c.pid } else { 0 },
    });
    if let Some(h) = &c.health {
        state["Health"] = serde_json::json!({ "Status": h });
    }
    serde_json::json!({
        "Id": c.id,
        "Name": format!("/{}", c.name),
        "State": state,
        "RestartCount": c.restart_count,
        "Config": { "Labels": c.labels, "Tty": false },
    })
}

fn frame(stderr: bool, text: &str) -> Bytes {
    let payload = text.as_bytes();
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(if stderr { 2 } else { 1 });
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn stats_doc(i: u64) -> String {
    serde_json::json!({
        "cpu_stats": { "cpu_usage": { "total_usage": 200 + i * 100 }, "system_cpu_usage": 2000 + i * 1000, "online_cpus": 2 },
        "precpu_stats": { "cpu_usage": { "total_usage": 100 + i * 100 }, "system_cpu_usage": 1000 + i * 1000 },
        "memory_stats": { "usage": 50_000_000u64, "limit": 100_000_000u64 },
        "networks": { "eth0": { "rx_bytes": 1000, "tx_bytes": 2000 }, "eth1": { "rx_bytes": 1, "tx_bytes": 2 } },
        "blkio_stats": { "io_service_bytes_recursive": [ { "op": "read", "value": 4096 }, { "op": "write", "value": 8192 }, { "op": "Read", "value": 4 } ] },
        "pids_stats": { "current": 3 }
    })
    .to_string()
        + "\n"
}

async fn handle(State(app): State<App>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    app.state
        .lock()
        .expect("lock")
        .seen
        .push(format!("{method} {path}?{query}"));
    if let (Some(max), Some(asked)) = (
        app.state.lock().expect("lock").max_api_minor,
        path.strip_prefix("/v1.")
            .and_then(|r| r.split_once('/'))
            .and_then(|(m, _)| m.parse::<u32>().ok()),
    ) {
        if asked > max {
            return (
                StatusCode::BAD_REQUEST,
                [("content-type", "application/json")],
                serde_json::json!({ "message": format!("client version 1.{asked} is too new. Maximum supported API version is 1.{max}") }).to_string(),
            )
                .into_response();
        }
    }
    // Strip the `/v1.xx` prefix bollard adds.
    let rest = match path.strip_prefix("/v1.") {
        Some(r) => r.split_once('/').map(|(_, p)| format!("/{p}")).unwrap_or_default(),
        None => path.clone(),
    };
    let segs: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match (&method, segs.as_slice()) {
        (&Method::GET | &Method::HEAD, ["_ping"]) => {
            let max = app.state.lock().expect("lock").max_api_minor.unwrap_or(47);
            (StatusCode::OK, [("api-version", format!("1.{max}"))], "OK").into_response()
        }
        (&Method::GET, ["version"]) => {
            let max = app.state.lock().expect("lock").max_api_minor.unwrap_or(47);
            json(serde_json::json!({ "Version": "27.3.1-fake", "ApiVersion": format!("1.{}", max.min(47)), "MinAPIVersion": "1.24" }))
        }
        (&Method::GET, ["info"]) => {
            let st = app.state.lock().expect("lock");
            let running = st.containers.iter().filter(|c| c.state == "running").count();
            json(serde_json::json!({ "Containers": st.containers.len(), "ContainersRunning": running }))
        }
        (&Method::GET, ["containers", "json"]) => {
            let st = app.state.lock().expect("lock");
            json(serde_json::Value::Array(st.containers.iter().map(list_row).collect()))
        }
        (&Method::GET, ["containers", id, "json"]) => {
            let st = app.state.lock().expect("lock");
            match st.containers.iter().find(|c| c.id == *id || c.name == *id) {
                Some(c) => json(inspect_doc(c)),
                None => not_found(id),
            }
        }
        (&Method::POST, ["containers", id, verb @ ("start" | "stop" | "restart")]) => {
            let (name, scripted, delay) = {
                let st = app.state.lock().expect("lock");
                let Some(c) = st.containers.iter().find(|c| c.id == *id) else {
                    return not_found(id);
                };
                let key = format!("{verb}:{}", c.name);
                (c.name.clone(), st.scripted.get(&key).copied(), st.action_delay_ms)
            };
            app.state
                .lock()
                .expect("lock")
                .calls
                .push(format!("{verb}:begin:{name}"));
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            let mut st = app.state.lock().expect("lock");
            st.calls.push(format!("{verb}:end:{name}"));
            if let Some(code) = scripted {
                let status = StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                return (status, [("content-type", "application/json")], serde_json::json!({ "message": format!("scripted {code}") }).to_string()).into_response();
            }
            let Some(c) = st.containers.iter_mut().find(|c| c.id == *id) else {
                return not_found(id);
            };
            match *verb {
                "start" if c.state == "running" => StatusCode::NOT_MODIFIED.into_response(),
                "stop" if c.state != "running" => StatusCode::NOT_MODIFIED.into_response(),
                "start" | "restart" => {
                    c.state = "running".into();
                    c.restart_count += u32::from(*verb == "restart");
                    StatusCode::NO_CONTENT.into_response()
                }
                _ => {
                    c.state = "exited".into();
                    StatusCode::NO_CONTENT.into_response()
                }
            }
        }
        (&Method::GET, ["containers", id, "logs"]) => {
            let lines = {
                let st = app.state.lock().expect("lock");
                match st.containers.iter().find(|c| c.id == *id || c.name == *id) {
                    Some(c) => c.logs.clone(),
                    None => return not_found(id),
                }
            };
            let follow = query.contains("follow=true");
            let frames = stream::iter(lines.into_iter().enumerate().map(|(i, (stderr, text))| {
                let ts = format!("2026-12-25T10:00:{:02}.{:03}000000Z", i % 60, i % 1000);
                Ok::<Bytes, Infallible>(frame(stderr, &format!("{ts} {text}\n")))
            }));
            let body = if follow {
                // Like Docker: a follow ends once the container is no longer running.
                let st = app.state.clone();
                let cid = (*id).to_string();
                let until_stopped = stream::unfold((), move |()| {
                    let st = st.clone();
                    let cid = cid.clone();
                    async move {
                        loop {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                            let running = st
                                .lock()
                                .expect("lock")
                                .containers
                                .iter()
                                .find(|c| c.id == cid || c.name == cid)
                                .is_some_and(|c| c.state == "running");
                            if !running {
                                return None::<(Result<Bytes, Infallible>, ())>;
                            }
                        }
                    }
                });
                Body::from_stream(frames.chain(until_stopped))
            } else {
                Body::from_stream(frames)
            };
            (StatusCode::OK, [("content-type", "application/vnd.docker.multiplexed-stream")], body).into_response()
        }
        (&Method::GET, ["containers", id, "stats"]) => {
            if !app.state.lock().expect("lock").containers.iter().any(|c| c.id == *id) {
                return not_found(id);
            }
            let samples = stream::unfold(0u64, |i| async move {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Some((Ok::<Bytes, Infallible>(Bytes::from(stats_doc(i))), i + 1))
            });
            (StatusCode::OK, [("content-type", "application/json")], Body::from_stream(samples)).into_response()
        }
        (&Method::GET, ["events"]) => {
            let rx = app.events.subscribe();
            let events = stream::unfold(rx, |mut rx| async move {
                loop {
                    match rx.recv().await {
                        Ok(line) => return Some((Ok::<Bytes, Infallible>(Bytes::from(line + "\n")), rx)),
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            });
            (StatusCode::OK, [("content-type", "application/json")], Body::from_stream(events)).into_response()
        }
        _ => {
            app.state
                .lock()
                .expect("lock")
                .unexpected
                .push(format!("{method} {path}"));
            (StatusCode::NOT_FOUND, "not in the fake's allowlist").into_response()
        }
    }
}

impl FakeDocker {
    pub async fn start(containers: Vec<FakeContainer>) -> Self {
        Self::start_with_max_api(containers, None).await
    }

    /// An Engine whose newest API is `1.<max_api_minor>` (e.g. 44), like a
    /// Docker older than the client's default API version.
    pub async fn start_with_max_api(containers: Vec<FakeContainer>, max_api_minor: Option<u32>) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).expect("bind fake docker socket");
        let state = Arc::new(Mutex::new(DockerState {
            containers,
            max_api_minor,
            ..DockerState::default()
        }));
        let (events, _) = broadcast::channel(64);
        let app = App {
            state: state.clone(),
            events: events.clone(),
        };
        let router = Router::new().fallback(handle).with_state(app);
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            socket,
            state,
            events,
            _dir: Arc::new(dir),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().expect("lock").calls.clone()
    }

    pub fn unexpected(&self) -> Vec<String> {
        self.state.lock().expect("lock").unexpected.clone()
    }

    pub fn seen(&self) -> Vec<String> {
        self.state.lock().expect("lock").seen.clone()
    }

    pub fn script(&self, verb: &str, name: &str, status: u16) {
        self.state
            .lock()
            .expect("lock")
            .scripted
            .insert(format!("{verb}:{name}"), status);
    }

    pub fn set_delay(&self, ms: u64) {
        self.state.lock().expect("lock").action_delay_ms = ms;
    }

    pub fn rename(&self, id: &str, new_name: &str) {
        let mut st = self.state.lock().expect("lock");
        if let Some(c) = st.containers.iter_mut().find(|c| c.id == id) {
            c.name = new_name.into();
        }
    }

    /// Set a container's state as Docker would after it stopped or started.
    pub fn set_state(&self, id: &str, state: &str) {
        let mut st = self.state.lock().expect("lock");
        if let Some(c) = st.containers.iter_mut().find(|c| c.id == id) {
            c.state = state.into();
        }
    }

    /// Append a log line to a container's history.
    pub fn push_log(&self, id: &str, stderr: bool, text: &str) {
        let mut st = self.state.lock().expect("lock");
        if let Some(c) = st.containers.iter_mut().find(|c| c.id == id) {
            c.logs.push((stderr, text.into()));
        }
    }

    /// Remove a container (inspect and logs answer 404 afterwards).
    pub fn remove(&self, id: &str) {
        self.state.lock().expect("lock").containers.retain(|c| c.id != id);
    }

    pub fn emit_event(&self, action: &str, id: &str) {
        let _ = self.events.send(
            serde_json::json!({ "Type": "container", "Action": action, "Actor": { "ID": id, "Attributes": {} }, "time": 1 }).to_string(),
        );
    }
}
