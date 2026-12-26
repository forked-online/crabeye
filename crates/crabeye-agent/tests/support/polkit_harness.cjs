// Evaluates deploy/polkit/50-crabeye-systemd.rules with a stub `polkit`
// object and prints the verdict for each case. Used by tests/systemd.rs.
// Usage: node polkit_harness.cjs <rule file> '<json [{user, unit, verb, id}]>'
"use strict";
const fs = require("fs");
const [, , ruleFile, casesJson] = process.argv;
const rules = [];
const polkit = {
  Result: { YES: "yes", NO: "no", NOT_HANDLED: "not_handled" },
  addRule(f) { rules.push(f); },
};
new Function("polkit", fs.readFileSync(ruleFile, "utf8"))(polkit);
const out = JSON.parse(casesJson).map((c) => {
  const details = { unit: c.unit, verb: c.verb };
  const action = { id: c.id || "org.freedesktop.systemd1.manage-units", lookup: (k) => details[k] };
  const subject = { user: c.user || "crabeye" };
  for (const r of rules) {
    const v = r(action, subject);
    if (v !== polkit.Result.NOT_HANDLED) return v;
  }
  return "not_handled";
});
process.stdout.write(JSON.stringify(out));
