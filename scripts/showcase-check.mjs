// Demo helper for `scripts/demo.sh --showcase` (Node 22+, global WebSocket).
// Pure JSON plumbing: it never runs commands and takes no secrets except a
// single-use, 30 s ws-ticket on argv.
//
//   node showcase-check.mjs node-id <name>              < /api/nodes JSON  -> node id
//   node showcase-check.mjs node-info <name>            < /api/nodes JSON  -> one JSON line
//   node showcase-check.mjs audit <node_id>             < /api/audit JSON  -> one JSON line
//   node showcase-check.mjs ws <ws-url> <ticket> <node_id>                 -> one JSON line
//
// `ws` subscribes to SystemdUnits, Docker, the nginx.service journal and the
// blog-web-1 container log on <node_id>, waits (15 s max) for a unit snapshot,
// a Docker snapshot and a log batch from each source, prints a summary and
// exits 0; exits 1 with what was missing on timeout.

const [mode, ...args] = process.argv.slice(2);

async function stdinJson() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

function fail(msg) {
  console.error(msg);
  process.exit(1);
}

if (mode === "node-id" || mode === "node-info") {
  const [name] = args;
  const nodes = await stdinJson();
  const n = nodes.find((x) => x.name === name);
  if (!n) fail(`no node named ${name}`);
  if (mode === "node-id") {
    console.log(n.id);
  } else {
    console.log(
      JSON.stringify({
        online: n.online,
        hostname: n.host_info?.hostname,
        os_name: n.host_info?.os_name,
        kernel: n.host_info?.kernel,
        tailscale_ip: n.host_info?.tailscale_ip,
        systemd_system: n.capabilities?.systemd_system,
        systemd_user: n.capabilities?.systemd_user,
        docker: n.capabilities?.docker,
      }),
    );
  }
  process.exit(0);
}

if (mode === "audit") {
  const [nodeId] = args;
  const rows = (await stdinJson()).filter((r) => r.node_id === nodeId);
  console.log(
    JSON.stringify(
      rows.map((r) => ({
        action_type: r.action_type,
        status: r.status,
        reason: r.reason,
        skipped_protected: r.report?.skipped_protected?.map((m) => m.name),
      })),
    ),
  );
  process.exit(0);
}

if (mode !== "ws") fail("usage: showcase-check.mjs node-id|node-info|audit|ws ...");

const [base, ticket, nodeId] = args;
if (!base || !ticket || !nodeId) fail("usage: showcase-check.mjs ws <ws-url> <ticket> <node_id>");

const NGINX = { kind: "Unit", unit: { scope: { kind: "System" }, name: "nginx.service" } };
const got = { units: null, docker: null, unitLog: null, containerLog: null, errors: [] };
let containerSource = null;
const ws = new WebSocket(`${base}?ticket=${encodeURIComponent(ticket)}`);
const send = (type, topic) => ws.send(JSON.stringify({ type, data: { node_id: nodeId, topic } }));
const timer = setTimeout(() => {
  const missing = Object.entries(got).filter(([k, v]) => v === null).map(([k]) => k);
  fail(`timed out waiting for: ${missing.join(", ")}; stream errors: ${JSON.stringify(got.errors)}`);
}, 15_000);

function done() {
  if (!got.units || !got.docker || !got.unitLog || !got.containerLog) return;
  clearTimeout(timer);
  console.log(JSON.stringify(got));
  ws.close();
  process.exit(0);
}

ws.onopen = () => {
  send("Subscribe", { kind: "SystemdUnits" });
  send("Subscribe", { kind: "Docker" });
  send("Subscribe", { kind: "Logs", source: NGINX });
};
ws.onmessage = (ev) => {
  const msg = JSON.parse(String(ev.data));
  if (msg.data?.node_id !== nodeId) return;
  if (msg.type === "SystemdUnits" && !got.units) {
    const s = msg.data.snapshot;
    const unit = (n) => s.units.find((u) => u.name === n && u.scope.kind === "System");
    got.units = {
      count: s.units.length,
      scopes: s.scopes.map((x) => `${x.scope.kind}${x.scope.uid === undefined ? "" : `(${x.scope.uid})`}:${x.state}`),
      user_units: s.units.filter((u) => u.scope.kind === "User").length,
      nginx_pid: unit("nginx.service")?.main_pid ?? null,
      sshd_protected: Boolean(unit("sshd.service")?.protected_reason),
      failed: s.units.filter((u) => u.active_state === "failed").map((u) => u.name),
    };
  } else if (msg.type === "DockerSnapshot" && !got.docker) {
    const s = msg.data.snapshot;
    const web = s.containers.find((c) => c.name === "blog-web-1");
    const hub = s.containers.find((c) => c.name === "crabeye-hub");
    got.docker = {
      state: s.state,
      containers: s.containers.length,
      stacks: s.stacks.map((x) => `${x.project}:${x.running}/${x.total}`),
      protected: s.containers.filter((c) => c.protected_reason).map((c) => c.name),
      web_id: web?.id ?? null,
      web_pid: web?.pid ?? null,
      hub_id: hub?.id ?? null,
      exposures: [...new Set(s.containers.flatMap((c) => c.ports.map((p) => p.exposure).filter(Boolean)))].sort(),
    };
    if (web && !containerSource) {
      containerSource = { kind: "Container", id: web.id };
      send("Subscribe", { kind: "Logs", source: containerSource });
    }
  } else if (msg.type === "LogBatch") {
    const b = msg.data.batch;
    const summary = { lines: b.lines.length, dropped_lines: b.dropped_lines, first: b.lines[0]?.text ?? null };
    if (b.source.kind === "Unit" && !got.unitLog) got.unitLog = summary;
    if (b.source.kind === "Container" && !got.containerLog) got.containerLog = summary;
  } else if (msg.type === "StreamError") {
    got.errors.push(msg.data.message);
  }
  done();
};
ws.onerror = () => fail("WebSocket refused or failed");
