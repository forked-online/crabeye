// Demo check helper (scripts/demo.sh --check): open /ws/ui with a single-use
// ticket, subscribe to one node's SystemdUnits topic, print the first unit
// snapshot's scope states as JSON and exit 0; exit 1 after 10 s.
//
//   node scripts/ws-subscribe-check.mjs <ws://host/ws/ui> <ticket> <node_id>
//
// The ticket is read from argv (it is single use and expires in 30 s); the
// long-lived UI token is never passed to this script. Node 22+ (global WebSocket).

const [base, ticket, nodeId] = process.argv.slice(2);
if (!base || !ticket || !nodeId) {
  console.error("usage: ws-subscribe-check.mjs <ws-url> <ticket> <node_id>");
  process.exit(2);
}
const ws = new WebSocket(`${base}?ticket=${encodeURIComponent(ticket)}`);
const timer = setTimeout(() => {
  console.error("no SystemdUnits snapshot within 10 s");
  process.exit(1);
}, 10_000);
ws.onopen = () => {
  ws.send(JSON.stringify({ type: "Subscribe", data: { node_id: nodeId, topic: { kind: "SystemdUnits" } } }));
};
ws.onmessage = (ev) => {
  const msg = JSON.parse(String(ev.data));
  if (msg.type === "SystemdUnits" && msg.data.node_id === nodeId) {
    clearTimeout(timer);
    console.log(JSON.stringify({ scopes: msg.data.snapshot.scopes, units: msg.data.snapshot.units.length }));
    ws.close();
    process.exit(0);
  }
};
ws.onerror = () => {
  clearTimeout(timer);
  console.error("WebSocket refused or failed");
  process.exit(1);
};
