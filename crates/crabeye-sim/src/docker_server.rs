//! A Docker Engine API on a Unix socket, backed by [`Core`] state: the read
//! endpoints and start/stop/restart the agent's allowlist uses. Anything else
//! (create, exec, remove, ...) is answered 404 and recorded in `calls.log`.
//! Running containers are idle helper processes, so `State.Pid` is real.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use futures_util::stream::{self, StreamExt};
use tokio::sync::broadcast;

use crate::machine::{plan_container, ContainerVerb};
use crate::runtime::{ContainerRt, Core, LogRec};
use crate::timefmt::{human_duration, now_ns, rfc3339_nanos};

const ENGINE_VERSION: &str = "27.3.1";
const API_VERSION: &str = "1.47";
const ONLINE_CPUS: u64 = 2;

fn json(v: serde_json::Value) -> Response {
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        v.to_string(),
    )
        .into_response()
}

fn error(status: StatusCode, message: String) -> Response {
    (
        status,
        [("content-type", "application/json")],
        serde_json::json!({ "message": message }).to_string(),
    )
        .into_response()
}

fn status_text(c: &ContainerRt) -> String {
    let now = now_ns();
    if c.running {
        let up = human_duration(now.saturating_sub(c.started_at_ns) / 1_000_000_000);
        match c.spec.health {
            Some(h) => format!("Up {up} ({h})"),
            None => format!("Up {up}"),
        }
    } else {
        let ago = human_duration(now.saturating_sub(c.finished_at_ns) / 1_000_000_000);
        format!("Exited ({}) {ago} ago", c.exit_code)
    }
}

fn list_row(c: &ContainerRt) -> serde_json::Value {
    serde_json::json!({
        "Id": c.id,
        "Names": [format!("/{}", c.spec.name)],
        "Image": c.spec.image,
        "ImageID": format!("sha256:{}", crate::catalog::container_id(c.spec.image)),
        "Command": c.spec.process.argv0,
        "Created": i64::try_from(c.started_at_ns / 1_000_000_000).unwrap_or(0) - 120,
        "State": if c.running { "running" } else { "exited" },
        "Status": status_text(c),
        "Labels": c.spec.labels_map(),
        "Ports": c.spec.ports.iter().map(|p| {
            let mut v = serde_json::json!({ "PrivatePort": p.private, "Type": p.proto });
            if let Some(public) = p.public { v["PublicPort"] = serde_json::json!(public); }
            if let Some(ip) = p.ip { v["IP"] = serde_json::json!(ip); }
            v
        }).collect::<Vec<_>>(),
        "HostConfig": { "NetworkMode": c.spec.project.map_or("bridge".to_string(), |p| format!("{p}_default")) },
    })
}

fn inspect_doc(c: &ContainerRt) -> serde_json::Value {
    let mut state = serde_json::json!({
        "Status": if c.running { "running" } else { "exited" },
        "Running": c.running,
        "Paused": false,
        "Restarting": false,
        "OOMKilled": false,
        "Dead": false,
        "Pid": c.pid(),
        "ExitCode": if c.running { 0 } else { c.exit_code },
        "Error": "",
        "StartedAt": rfc3339_nanos(c.started_at_ns),
        "FinishedAt": if c.finished_at_ns > 0 { rfc3339_nanos(c.finished_at_ns) } else { "0001-01-01T00:00:00Z".to_string() },
    });
    if let Some(h) = c.spec.health {
        state["Health"] = serde_json::json!({
            "Status": if c.running { h } else { "unhealthy" },
            "FailingStreak": 0,
            "Log": [],
        });
    }
    serde_json::json!({
        "Id": c.id,
        "Created": rfc3339_nanos(c.started_at_ns.saturating_sub(120_000_000_000)),
        "Path": c.spec.process.argv0,
        "Args": [],
        "State": state,
        "Image": format!("sha256:{}", crate::catalog::container_id(c.spec.image)),
        "Name": format!("/{}", c.spec.name),
        "RestartCount": c.restart_count,
        "Driver": "overlay2",
        "Platform": "linux",
        "Config": {
            "Hostname": &c.id[..12],
            "Image": c.spec.image,
            "Labels": c.spec.labels_map(),
            "Tty": false,
        },
        "HostConfig": { "RestartPolicy": { "Name": "unless-stopped", "MaximumRetryCount": 0 } },
    })
}

/// One multiplexed-stream frame (8-byte header) as `docker logs` sends it.
fn frame(rec: &LogRec, timestamps: bool) -> Bytes {
    let text = if timestamps {
        format!("{} {}\n", rfc3339_nanos(rec.ts_ns), rec.text)
    } else {
        format!("{}\n", rec.text)
    };
    let payload = text.as_bytes();
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(if rec.stderr { 2 } else { 1 });
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    out.extend_from_slice(payload);
    Bytes::from(out)
}

fn stats_doc(c: &ContainerRt, i: u64) -> serde_json::Value {
    // Cumulative counters as the Engine reports them; one sample per second.
    let wobble = |k: f64| 1.0 + 0.25 * ((i as f64) * k).sin();
    let cpu_ns = |n: u64| -> u64 {
        if !c.running {
            return 0;
        }
        let per_sec = c.spec.cpu_pct / 100.0 * (ONLINE_CPUS as f64) * 1e9;
        (per_sec * (n as f64) * wobble(0.7)) as u64 + n * 1_000
    };
    let sys = |n: u64| 1_000_000_000_000u64 + n * ONLINE_CPUS * 1_000_000_000;
    let mem = if c.running {
        (c.spec.mem_mb as f64 * 1024.0 * 1024.0 * (1.0 + 0.05 * ((i as f64) * 0.3).sin())) as u64
    } else {
        0
    };
    let net = |base: u64| if c.running { base * (i + 50) } else { 0 };
    serde_json::json!({
        "read": rfc3339_nanos(now_ns()),
        "id": c.id,
        "name": format!("/{}", c.spec.name),
        "cpu_stats": {
            "cpu_usage": { "total_usage": cpu_ns(i + 100) },
            "system_cpu_usage": sys(i + 100),
            "online_cpus": ONLINE_CPUS,
        },
        "precpu_stats": {
            "cpu_usage": { "total_usage": cpu_ns(i + 99) },
            "system_cpu_usage": sys(i + 99),
            "online_cpus": ONLINE_CPUS,
        },
        "memory_stats": { "usage": mem, "limit": 2u64 * 1024 * 1024 * 1024 },
        "networks": { "eth0": { "rx_bytes": net(14_250), "tx_bytes": net(9_830) } },
        "blkio_stats": { "io_service_bytes_recursive": [
            { "major": 254, "minor": 0, "op": "read", "value": net(4_096) },
            { "major": 254, "minor": 0, "op": "write", "value": net(12_288) },
        ] },
        "pids_stats": { "current": if c.running { c.spec.pids } else { 0 } },
    })
}

fn find<'a>(cs: &'a [ContainerRt], key: &str) -> Option<&'a ContainerRt> {
    cs.iter().find(|c| c.id == key || c.spec.name == key)
}

async fn act(core: Arc<Core>, id: String, verb: ContainerVerb) -> Response {
    let (name, plan, stop_helper, spec) = {
        let mut st = core.state();
        let Some(c) = st.containers.iter_mut().find(|c| c.id == id) else {
            return error(StatusCode::NOT_FOUND, format!("No such container: {id}"));
        };
        let plan = plan_container(c.running, verb);
        let helper = if plan.stop_process {
            c.helper.take()
        } else {
            None
        };
        (c.spec.name, plan, helper, c.spec.process)
    };
    let verb_word = match verb {
        ContainerVerb::Start => "start",
        ContainerVerb::Stop => "stop",
        ContainerVerb::Restart => "restart",
    };
    core.record_call(&format!("docker {verb_word} {name}"));
    if plan.status == 304 {
        return StatusCode::NOT_MODIFIED.into_response();
    }
    tokio::time::sleep(Duration::from_millis(250)).await;
    if let Some(h) = stop_helper {
        let _ = tokio::task::spawn_blocking(move || h.stop()).await;
        let mut st = core.state();
        if let Some(c) = st.containers.iter_mut().find(|c| c.id == id) {
            c.running = false;
            c.exit_code = 0;
            c.finished_at_ns = now_ns();
        }
        drop(st);
        core.docker_event(&id, name, "die");
        core.docker_event(&id, name, "stop");
    }
    if plan.start_process {
        let helper = match core.spawner.spawn(spec).await {
            Ok(h) => h,
            Err(e) => {
                return error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("starting {name}: {e}"),
                );
            }
        };
        let mut st = core.state();
        if let Some(c) = st.containers.iter_mut().find(|c| c.id == id) {
            c.helper = Some(helper);
            c.running = true;
            c.exit_code = 0;
            c.started_at_ns = now_ns();
            if plan.count_restart {
                c.restart_count += 1;
            }
        }
        drop(st);
        core.docker_event(
            &id,
            name,
            if plan.count_restart {
                "restart"
            } else {
                "start"
            },
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

fn logs(core: Arc<Core>, id: &str, q: &HashMap<String, String>) -> Response {
    let flag = |k: &str| q.get(k).is_some_and(|v| v == "true" || v == "1");
    let (stdout, stderr) = (flag("stdout"), flag("stderr"));
    let timestamps = flag("timestamps");
    let tail = q.get("tail").and_then(|t| t.parse::<usize>().ok());
    let (history, rx, follow) = {
        let st = core.state();
        let Some(c) = find(&st.containers, id) else {
            return error(StatusCode::NOT_FOUND, format!("No such container: {id}"));
        };
        let rx = core.docker_logs.subscribe();
        let wanted: Vec<LogRec> = c
            .logs
            .iter()
            .filter(|r| (r.stderr && stderr) || (!r.stderr && stdout))
            .cloned()
            .collect();
        let skip = tail.map_or(0, |t| wanted.len().saturating_sub(t));
        // Docker ends a follow on a stopped container after the history.
        (wanted[skip..].to_vec(), rx, flag("follow") && c.running)
    };
    let cid = match find(&core.state().containers, id) {
        Some(c) => c.id.clone(),
        None => return error(StatusCode::NOT_FOUND, format!("No such container: {id}")),
    };
    let past = stream::iter(
        history
            .into_iter()
            .map(move |r| Ok::<Bytes, Infallible>(frame(&r, timestamps))),
    );
    let body = if follow {
        // Docker ends a follow when the container stops (checked a few times
        // a second); the agent then waits for it to run again and re-attaches.
        let live = stream::unfold((rx, core), move |(mut rx, core)| {
            let cid = cid.clone();
            async move {
                let mut check = tokio::time::interval(Duration::from_millis(200));
                loop {
                    tokio::select! {
                        got = rx.recv() => match got {
                            Ok((id, rec))
                                if id == cid && ((rec.stderr && stderr) || (!rec.stderr && stdout)) =>
                            {
                                return Some((Ok::<Bytes, Infallible>(frame(&rec, timestamps)), (rx, core)));
                            }
                            Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => return None,
                        },
                        _ = check.tick() => {
                            let running = core
                                .state()
                                .containers
                                .iter()
                                .find(|c| c.id == cid)
                                .is_some_and(|c| c.running);
                            if !running {
                                return None;
                            }
                        }
                    }
                }
            }
        });
        Body::from_stream(past.chain(live))
    } else {
        Body::from_stream(past)
    };
    (
        StatusCode::OK,
        [("content-type", "application/vnd.docker.multiplexed-stream")],
        body,
    )
        .into_response()
}

fn stats(core: Arc<Core>, id: &str, q: &HashMap<String, String>) -> Response {
    let cid = match find(&core.state().containers, id) {
        Some(c) => c.id.clone(),
        None => return error(StatusCode::NOT_FOUND, format!("No such container: {id}")),
    };
    let streaming = q.get("stream").is_none_or(|v| v == "true" || v == "1");
    let sample = move |core: &Core, i: u64| -> Option<Bytes> {
        let st = core.state();
        let c = st.containers.iter().find(|c| c.id == cid)?;
        Some(Bytes::from(stats_doc(c, i).to_string() + "\n"))
    };
    if !streaming {
        let one = sample(&core, 0).unwrap_or_default();
        return (StatusCode::OK, [("content-type", "application/json")], one).into_response();
    }
    let samples = stream::unfold((core, 0u64), move |(core, i)| {
        let sample = sample.clone();
        async move {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let b = sample(&core, i)?;
            Some((Ok::<Bytes, Infallible>(b), (core, i + 1)))
        }
    });
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        Body::from_stream(samples),
    )
        .into_response()
}

async fn handle(State(core): State<Arc<Core>>, req: Request) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let q: HashMap<String, String> = Query::<HashMap<String, String>>::try_from_uri(req.uri())
        .map(|Query(q)| q)
        .unwrap_or_default();
    // bollard prefixes every path with `/v1.xx`.
    let rest = match path.strip_prefix("/v1.") {
        Some(r) => r
            .split_once('/')
            .map(|(_, p)| format!("/{p}"))
            .unwrap_or_default(),
        None => path.clone(),
    };
    let segs: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match (&method, segs.as_slice()) {
        (&Method::GET | &Method::HEAD, ["_ping"]) => (
            StatusCode::OK,
            [("api-version", API_VERSION), ("content-type", "text/plain")],
            "OK",
        )
            .into_response(),
        (&Method::GET, ["version"]) => json(serde_json::json!({
            "Version": ENGINE_VERSION,
            "ApiVersion": API_VERSION,
            "MinAPIVersion": "1.24",
            "Os": "linux",
            "Arch": "amd64",
            "KernelVersion": "6.1.0-28-cloud-amd64",
            "Platform": { "Name": "Docker Engine - Community (crabeye showcase simulator)" },
        })),
        (&Method::GET, ["info"]) => {
            let st = core.state();
            let running = st.containers.iter().filter(|c| c.running).count();
            json(serde_json::json!({
                "Containers": st.containers.len(),
                "ContainersRunning": running,
                "ContainersPaused": 0,
                "ContainersStopped": st.containers.len() - running,
                "Images": st.containers.len(),
                "ServerVersion": ENGINE_VERSION,
                "OperatingSystem": "Debian GNU/Linux 12 (bookworm)",
                "NCPU": ONLINE_CPUS,
                "Name": "vps-showcase",
            }))
        }
        (&Method::GET, ["containers", "json"]) => {
            let all = q.get("all").is_some_and(|v| v == "true" || v == "1");
            let mut filters: HashMap<String, Vec<String>> = q
                .get("filters")
                .and_then(|f| serde_json::from_str::<HashMap<String, Vec<String>>>(f).ok())
                .unwrap_or_default();
            let labels = filters.remove("label").unwrap_or_default();
            // Like Docker: an id filter matches a prefix of the full id.
            let ids = filters.remove("id").unwrap_or_default();
            let st = core.state();
            let rows = st
                .containers
                .iter()
                .filter(|c| all || c.running)
                .filter(|c| ids.is_empty() || ids.iter().any(|i| c.id.starts_with(i.as_str())))
                .filter(|c| {
                    let m = c.spec.labels_map();
                    labels.iter().all(|l| match l.split_once('=') {
                        Some((k, v)) => m.get(k).is_some_and(|x| x == v),
                        None => m.contains_key(l.as_str()),
                    })
                })
                .map(list_row)
                .collect();
            json(serde_json::Value::Array(rows))
        }
        (&Method::GET, ["containers", id, "json"]) => {
            let st = core.state();
            match find(&st.containers, id) {
                Some(c) => json(inspect_doc(c)),
                None => error(StatusCode::NOT_FOUND, format!("No such container: {id}")),
            }
        }
        (&Method::POST, ["containers", id, verb @ ("start" | "stop" | "restart")]) => {
            let verb = match *verb {
                "start" => ContainerVerb::Start,
                "stop" => ContainerVerb::Stop,
                _ => ContainerVerb::Restart,
            };
            act(core.clone(), (*id).to_string(), verb).await
        }
        (&Method::GET, ["containers", id, "logs"]) => logs(core.clone(), id, &q),
        (&Method::GET, ["containers", id, "stats"]) => stats(core.clone(), id, &q),
        (&Method::GET, ["events"]) => {
            let rx = core.docker_events.subscribe();
            let events = stream::unfold(rx, |mut rx| async move {
                loop {
                    match rx.recv().await {
                        Ok(line) => {
                            return Some((Ok::<Bytes, Infallible>(Bytes::from(line + "\n")), rx))
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => return None,
                    }
                }
            });
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                Body::from_stream(events),
            )
                .into_response()
        }
        _ => {
            core.record_call(&format!("docker REFUSED {method} {path}"));
            error(
                StatusCode::NOT_FOUND,
                format!("{method} {path} is not served by the crabeye showcase simulator"),
            )
        }
    }
}

/// Serve the Engine API on `listener` until the task is aborted.
pub(crate) async fn serve(core: Arc<Core>, listener: tokio::net::UnixListener) {
    let router = Router::new().fallback(handle).with_state(core);
    if let Err(e) = axum::serve(listener, router).await {
        eprintln!("crabeye-sim: Docker API stopped: {e}");
    }
}
