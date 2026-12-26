// Demo helper for `scripts/demo.sh --showcase` (Node 22+, global WebSocket).
// Pure JSON plumbing: it never runs commands and takes no secrets except a
// single-use, 30 s ws-ticket on argv.
//
//   node showcase-check.mjs node-id <name>              < /api/nodes JSON  -> node id
//   node showcase-check.mjs node-info <name>            < /api/nodes JSON  -> one JSON line
//   node showcase-check.mjs audit <node_id>             < /api/audit JSON  -> one JSON line
//   node showcase-check.mjs ws <ws-url> <ticket> <node_id>                 -> one JSON line
//   node showcase-check.mjs security <ws-url> <ticket> <node_id>           -> one JSON line
//   node showcase-check.mjs row <audit_id>              < /api/audit JSON  -> that row's status
//   node showcase-check.mjs storage <ws-url> <ticket> <node_id> [refresh]  -> one JSON line
//   node showcase-check.mjs prune-row               < /api/audit JSON  -> the last DockerPrune row
//
// `storage` subscribes to the Storage topic, waits (25 s max) for a
// StorageSnapshot in which every disk has a SMART result and for two DiskIo
// samples (the second has rates), optionally sends RefreshSmart ("Check
// now") and waits for the snapshot that answers it, then prints a summary
// (pools with subvolume / bind mount counts, device chain, inode use, disks'
// SMART states, I/O rows, Docker df).
//
// `security` subscribes to the Security topic, waits (15 s max) for one
// SecuritySnapshot and prints a summary (Fail2ban jails and bans, firewall
// backend / policy / SSH ports / managed, foreign and protected rules,
// Effective Exposure classes).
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
        sec_helper: n.capabilities?.sec_helper ?? "Unavailable",
        fail2ban: n.capabilities?.fail2ban,
        firewall: n.capabilities?.firewall,
        storage: n.capabilities?.storage,
        smart: n.capabilities?.smart ?? "Unavailable",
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

if (mode === "prune-row") {
  const rows = (await stdinJson()).filter((r) => r.target?.kind === "DockerPrune");
  const r = rows[0];
  console.log(
    JSON.stringify(
      r
        ? {
            action_type: r.action_type,
            status: r.status,
            report: r.report?.kind ?? null,
            removed: r.report?.removed_containers?.map((m) => m.name) ?? [],
            kept: r.report?.skipped_protected?.map((m) => m.name) ?? [],
          }
        : null,
    ),
  );
  process.exit(0);
}

if (mode === "storage") {
  const [base, ticket, nodeId, refresh] = args;
  if (!base || !ticket || !nodeId) fail("usage: showcase-check.mjs storage <ws-url> <ticket> <node_id> [refresh]");
  const ws = new WebSocket(`${base}?ticket=${encodeURIComponent(ticket)}`);
  const timer = setTimeout(() => fail("timed out waiting for Storage frames"), 25_000);
  const send = (type, data) => ws.send(JSON.stringify({ type, data }));
  let snap = null;
  let ioSamples = 0;
  let lastIo = null;
  let nonzero = false;
  let refreshSent = false;
  let refreshAnswered = false;
  const summary = () => {
    const s = snap;
    const pools = s.pools.map((p) => {
      const chain = p.chains[0]?.links ?? [];
      const crypt = chain.find((l) => l.kind === "Crypt");
      return {
        fs: p.fstype,
        mp: p.mount_point,
        class: p.class,
        subvols: p.subvolumes.length,
        binds: p.bind_mounts.length,
        chain: chain.map((l) => l.name).join(">"),
        luks: crypt?.label ?? null,
        inodes: p.inodes.kind === "Known" ? Math.round(p.inodes.used_pct) : p.inodes.kind === "NotApplicable" ? "N/A" : "unknown",
        bytes_pct: p.bytes ? Math.round(p.bytes.used_pct) : null,
      };
    });
    const d = s.docker;
    return {
      state: s.state,
      detail: s.detail,
      smart_state: s.smart_state,
      smart_detail: s.smart_detail,
      hidden_mounts: s.hidden_mounts,
      block_pools: s.pools.filter((p) => p.class === "Block").length,
      pools,
      disks: Object.fromEntries(s.disks.map((x) => [x.name, x.smart?.state ?? "unchecked"])),
      io: { samples: ioSamples, rows: (lastIo?.disks ?? []).map((r) => r.name), nonzero },
      docker: d
        ? {
            state: d.state,
            reclaimable_gt0:
              d.images.reclaimable_bytes + d.containers.reclaimable_bytes + d.build_cache.reclaimable_bytes > 0,
            dangling: d.dangling_images,
            volumes: d.volumes.count,
            stopped: d.stopped_containers.map((c) => c.name),
            protected: d.stopped_containers.filter((c) => c.protected_reason).map((c) => c.name),
          }
        : null,
      refresh_answered: refreshAnswered,
    };
  };
  const ready = () => snap && ioSamples >= 2 && snap.disks.every((x) => x.smart);
  const finish = () => {
    clearTimeout(timer);
    console.log(JSON.stringify(summary()));
    ws.close();
    process.exit(0);
  };
  ws.onopen = () => send("Subscribe", { node_id: nodeId, topic: { kind: "Storage" } });
  ws.onerror = () => fail("WebSocket refused or failed");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.data?.node_id !== nodeId) return;
    if (msg.type === "StreamError") fail(`stream error: ${msg.data.message}`);
    if (msg.type === "DiskIo") {
      ioSamples += 1;
      lastIo = msg.data.sample;
      if (lastIo.disks.some((r) => r.read_bytes_per_sec > 0 || r.write_bytes_per_sec > 0)) nonzero = true;
    } else if (msg.type === "StorageSnapshot") {
      if (refreshSent) refreshAnswered = true;
      snap = msg.data.snapshot;
    } else {
      return;
    }
    if (refreshSent && refreshAnswered) finish();
    if (!refreshSent && ready()) {
      if (refresh === "refresh") {
        refreshSent = true;
        send("RefreshSmart", { node_id: nodeId });
      } else {
        finish();
      }
    }
  };
} else if (mode === "row") {
  const [id] = args;
  const row = (await stdinJson()).find((r) => r.id === id);
  console.log(row ? row.status : "missing");
  process.exit(0);
}

if (mode === "security") {
  const [base, ticket, nodeId] = args;
  if (!base || !ticket || !nodeId) fail("usage: showcase-check.mjs security <ws-url> <ticket> <node_id>");
  const ws = new WebSocket(`${base}?ticket=${encodeURIComponent(ticket)}`);
  const timer = setTimeout(() => fail("timed out waiting for a SecuritySnapshot"), 15_000);
  ws.onopen = () => ws.send(JSON.stringify({ type: "Subscribe", data: { node_id: nodeId, topic: { kind: "Security" } } }));
  ws.onerror = () => fail("WebSocket refused or failed");
  ws.onmessage = (ev) => {
    const msg = JSON.parse(String(ev.data));
    if (msg.data?.node_id !== nodeId) return;
    if (msg.type === "StreamError") fail(`stream error: ${msg.data.message}`);
    if (msg.type !== "SecuritySnapshot") return;
    clearTimeout(timer);
    const s = msg.data.snapshot;
    const bans = s.fail2ban.jails.flatMap((j) => j.banned.map((b) => ({ jail: j.name, ...b })));
    const fw = s.firewall;
    console.log(
      JSON.stringify({
        helper: s.helper,
        helper_detail: s.helper_detail,
        f2b: {
          state: s.fail2ban.state,
          ban_times: s.fail2ban.ban_times,
          jails: s.fail2ban.jails.map((j) => j.name),
          bans: bans.map((b) => `${b.jail}:${b.ip}`),
          with_ttl: bans.filter((b) => (b.remaining_secs ?? 0) > 0).length,
          permanent: bans.filter((b) => b.permanent).length,
          whitelist: s.fail2ban.whitelist.map((w) => w.cidr),
        },
        fw: {
          state: fw.state,
          backend: fw.backend,
          active: fw.active,
          default_incoming: fw.default_incoming,
          ssh_ports: fw.ssh_ports,
          ssh_port_source: fw.ssh_port_source,
          managed: fw.rules.filter((r) => r.managed).length,
          foreign: fw.rules.filter((r) => !r.managed).length,
          protected: fw.rules.filter((r) => r.protected_reason).length,
          unparsed: fw.unparsed_rules,
          docker_chains: fw.docker_chains,
          pending: fw.pending?.change_id ?? null,
          warnings: fw.warnings,
        },
        exposure: {
          classes: [...new Set(s.exposure.map((e) => e.class))].sort(),
          entries: s.exposure.length,
          uncertain_internet: s.exposure.filter((e) => e.class === "INTERNET_REACHABLE" && !e.certain).length,
          certain_internet: s.exposure.filter((e) => e.class === "INTERNET_REACHABLE" && e.certain).length,
        },
      }),
    );
    ws.close();
    process.exit(0);
  };
} else if (mode !== "ws" && mode !== "storage") fail("usage: showcase-check.mjs node-id|node-info|audit|row|prune-row|ws|security|storage ...");

if (mode === "ws") {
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
}
