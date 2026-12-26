import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

// jsdom does no layout, so these pin the CSS rules the live 390/360/1280/1500
// measurements depend on (round 3). Live verification is in the PR's QA notes.
// Vitest runs from apps/ui (vitest.config root); css imports are stubbed to "" there.
const css = readFileSync(resolve(process.cwd(), "src/index.css"), "utf8").replace(/\s+/g, " ");
const rule = (selector: string) => {
  const esc = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const m = new RegExp(`(?:^|[}\\s,])${esc}\\s*(?:,[^{]*)?\\{([^}]*)\\}`).exec(css);
  return m ? m[1]! : "";
};

describe("layout CSS contract", () => {
  it("opts live lists out of browser scroll anchoring (R3-M3)", () => {
    expect(rule(".no-anchor")).toMatch(/overflow-anchor:\s*none/);
  });

  it("fixed-column Docker/Services tables with ellipsized status text and same-width Stats (R3-M5)", () => {
    expect(rule("table.tbl-fixed")).toMatch(/table-layout:\s*fixed/);
    expect(rule(".ellip")).toMatch(/text-overflow:\s*ellipsis/);
    expect(rule(".ellip")).toMatch(/white-space:\s*nowrap/);
    expect(rule(".btn-stats")).toMatch(/min-width/);
    expect(rule(".tbl-fixed .col-actions")).toMatch(/width/);
  });

  it("modal: long tokens wrap and it scrolls within the viewport (G3B-L2, G3B-L5)", () => {
    expect(rule(".modal")).toMatch(/overflow-wrap:\s*anywhere/);
    expect(rule(".modal")).toMatch(/max-height/);
    expect(rule(".modal")).toMatch(/overflow(-y)?:\s*auto/);
  });

  it("a long unspaced action label wraps inside the toast and the audit item (Neon M3)", () => {
    // DockerPrune(stopped_containers+dangling_images+build_cache) has no spaces.
    expect(rule(".toast")).toMatch(/max-width:\s*calc\(100vw - 36px\)/);
    expect(rule(".toast")).toMatch(/overflow-wrap:\s*anywhere/);
    expect(rule(".audit-item")).toMatch(/overflow-wrap:\s*anywhere/);
  });

  it("phones: port chips never break mid-word; touch chips are at least 44 px wide (G3B-L3, G3B-L4)", () => {
    expect(rule(".cards-sm .port")).toMatch(/white-space:\s*nowrap/);
    expect(css).toMatch(/@media \(pointer: coarse\) \{[^@]*\.chip[^{]*\{[^}]*min-width:\s*44px/);
  });

  it("phones: a jail's banned list spans the whole card and Unban never wraps (P3-M6)", () => {
    // The sub-row is a 2-column grid row on phones; its one cell sat in one
    // column (153 of 342 px at 390x844) and "Unban" wrapped.
    expect(rule(".cards-sm tr.sub-row")).toMatch(/display:\s*block/);
    expect(rule(".cards-sm tr.sub-row td")).toMatch(/display:\s*block/);
    expect(rule(".ban-item .btn")).toMatch(/white-space:\s*nowrap/);
    expect(css).toMatch(/@media \(max-width: 640px\) \{[^@]*\.ban-item \{[^}]*grid-template-columns:\s*minmax\(0, 1fr\) auto/);
  });

  it("phones: the Exposure class badges wrap instead of overlapping their neighbour (G3-L1)", () => {
    // DOCKER_BYPASSES_UFW (nowrap) ran into the "uncertain" badge at 390/360 px.
    expect(rule(".exp-row .badge")).toMatch(/white-space:\s*normal/);
    expect(rule(".exp-row .badge")).toMatch(/max-width:\s*100%/);
  });
});
