// Overview: CPUs, the process state machine (live), process table, memory, locks.
import { S, on, emit, call, h, hex, stateBadge, isRiscv } from "../core.js";
import { bootCard } from "./cpu.js";

const NODES = {
  UNUSED: [10, 95], EMBRYO: [180, 95], RUNNABLE: [320, 22], RUNNING: [520, 22], SLEEPING: [420, 168], ZOMBIE: [610, 168],
};
const W = 98, HH = 38;
const EDGES = [
  ["UNUSED", "EMBRYO", "allocproc"], ["EMBRYO", "RUNNABLE", "fork/userinit"], ["RUNNABLE", "RUNNING", "scheduler"],
  ["RUNNING", "RUNNABLE", "yield"], ["RUNNING", "SLEEPING", "sleep"], ["SLEEPING", "RUNNABLE", "wakeup"],
  ["RUNNING", "ZOMBIE", "exit"], ["ZOMBIE", "UNUSED", "wait (parent)"],
];

function fsm(procs) {
  const NS = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", "0 0 720 250");
  svg.setAttribute("class", "fsm");
  const el = (tag, attrs, text) => {
    const e = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    if (text != null) e.textContent = text;
    return e;
  };
  const defs = el("defs", {});
  const mk = el("marker", { id: "arrow", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" });
  mk.append(el("path", { d: "M0,0 L10,5 L0,10 z", fill: "currentColor", class: "muted" }));
  defs.append(mk); svg.append(defs);
  const center = (s) => [NODES[s][0] + W / 2, NODES[s][1] + HH / 2];
  const border = (a, b) => { // point on a's box edge toward b
    const [ax, ay] = center(a), [bx, by] = center(b);
    const dx = bx - ax, dy = by - ay;
    const t = Math.min(Math.abs((W / 2) / (dx || 1e-9)), Math.abs((HH / 2) / (dy || 1e-9)));
    return [ax + dx * t, ay + dy * t];
  };
  for (const [a, b, label] of EDGES) {
    let [x1, y1] = border(a, b), [x2, y2] = border(b, a);
    let d, lx, ly;
    if (a === "ZOMBIE" && b === "UNUSED") {
      d = `M${NODES.ZOMBIE[0] + W / 2},${NODES.ZOMBIE[1] + HH} C${NODES.ZOMBIE[0] + W / 2},245 60,245 60,${NODES.UNUSED[1] + HH}`;
      lx = 330; ly = 240;
    } else if ((a === "RUNNABLE" && b === "RUNNING") || (a === "RUNNING" && b === "RUNNABLE")) {
      const off = a === "RUNNABLE" ? -9 : 9;
      y1 += off; y2 += off; d = `M${x1},${y1} L${x2},${y2}`;
      lx = (x1 + x2) / 2; ly = y1 + (off < 0 ? -4 : 13);
    } else {
      d = `M${x1},${y1} L${x2},${y2}`; lx = (x1 + x2) / 2; ly = (y1 + y2) / 2 - 6;
    }
    svg.append(el("path", { d, class: "edge", style: "color: var(--muted)" }));
    svg.append(el("text", { x: lx, y: ly, class: "elabel", "text-anchor": "middle" }, label));
  }
  const by = {};
  for (const p of procs) (by[p.state === "USED" ? "EMBRYO" : p.state] ||= []).push(p);
  const labelOf = (s) => s === "EMBRYO" && (S.profile?.states || []).includes("USED") ? "USED" : s;
  for (const [s, [x, y]] of Object.entries(NODES)) {
    const g = el("g", { class: "node" });
    const n = (by[s] || []).length;
    const rect = el("rect", { x, y, width: W, height: HH, rx: 7 });
    if (n) rect.setAttribute("style", `stroke: var(--s-${s.toLowerCase()}); stroke-width: 2.2`);
    g.append(rect);
    g.append(el("text", { x: x + W / 2, y: y + 16, "text-anchor": "middle" }, labelOf(s)));
    if (s !== "UNUSED") g.append(el("text", { x: x + W / 2, y: y + 30, "text-anchor": "middle", class: "cnt" }, n === 1 ? "1 process" : `${n} processes`));
    else g.append(el("text", { x: x + W / 2, y: y + 30, "text-anchor": "middle", class: "cnt" }, "free slots"));
    const names = (by[s] || []).slice(0, 4).map((p) => `${p.name}(${p.pid})`).join(" ");
    if (names) g.append(el("text", { x: x + W / 2, y: y + HH + 13, "text-anchor": "middle", class: "chip", style: `fill: var(--s-${s.toLowerCase()})` }, names + ((by[s] || []).length > 4 ? " …" : "")));
    svg.append(g);
  }
  return svg;
}

function guide() {
  const L = S.lens;
  const card = h("div", { class: "card guide" });
  card.append(h("div", { class: "row" }, h("b", {}, L.title), h("span", { class: "muted" }, "lens"), h("span", { class: "grow" }),
    h("button", { class: "small", onclick: () => call("lens", { id: null }) }, "turn off")));
  if (L.description) card.append(h("div", { class: "lens-desc", html: mdLite(L.description) }));
  if (L.checklist?.length) {
    const ul = h("div", { class: "checklist" });
    L.checklist.forEach((item, i) => {
      const key = `kscope-lens-${L.id}-${i}`;
      const cb = h("input", { type: "checkbox", onchange: () => localStorage.setItem(key, cb.checked ? "1" : "") });
      cb.checked = !!localStorage.getItem(key);
      ul.append(h("label", {}, cb, h("span", { html: mdLite(item) })));
    });
    card.append(ul);
  }
  const extras = [];
  if (L.disable?.length) extras.push(`turned off: ${L.disable.map((f) => S.features[f] || f).join(", ")}`);
  if (L.breakpoints?.length) extras.push(`breakpoints: ${L.breakpoints.join(", ")}`);
  if (L.trace?.length) extras.push(`tracing: ${L.trace.join(", ")}`);
  if (L.watch?.length) extras.push(`watching: ${L.watch.join(", ")}`);
  if (extras.length) card.append(h("div", { class: "muted", style: "font-size:12px; margin-top:6px" }, extras.join(" · ")));
  for (const n of S.lensNotes || []) card.append(h("div", { style: "font-size:12px; color: var(--warn)" }, "⚠ " + n));
  return card;
}

// tiny, safe markdown: escape everything, then `code`, **bold**, and line breaks
function mdLite(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]))
    .replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>").replace(/\n\n/g, "<br><br>");
}

export function initOverview(root) {
  let selectedPid = null;
  function render() {
    const snap = S.snapshot;
    root.innerHTML = "";
    // while a CPU is still in the boot sequence, say where (the kernel's data is not set up yet)
    const booting = S.state === "stopped" ? (S.stop?.threads || []).find((t) => t.cpu === S.selectedCpu && t.boot) : null;
    if (booting) {
      root.append(h("h3", {}, "Booting"), bootCard(booting),
        h("div", { class: "muted", style: "margin:-4px 0 12px; font-size:12px" },
          "Step with Step/Next: the source view follows the boot code. Processes and memory appear once main() has set them up."));
    }
    if (S.state === "off") { root.append(h("div", { class: "empty" }, "Powered off. Breakpoints you set now are kept; ⟲ Build & boot starts the machine again.")); return; }
    if (!snap) { root.append(h("div", { class: "empty" }, "Waiting for the kernel to boot…")); return; }
    if (!snap.ok) root.append(h("div", { class: "hint" }, `Could not read kernel state: ${snap.error}`));
    const procs = (snap.procs || []).filter((p) => !p.error);
    const live = snap.live ? h("span", { class: "live-dot" }, "● live: read from guest RAM while the kernel runs") :
      h("span", { class: "muted" }, "kernel paused");

    if (S.lens) root.append(guide());
    // CPUs
    root.append(h("h3", {}, "CPUs ", live));
    const cards = h("div", { class: "cards" });
    for (const c of snap.cpus || []) {
      const p = procs.find((p) => p.addr === c.proc);
      const t = S.stop?.threads?.find((t) => t.cpu === c.id);
      const where = S.state === "stopped" && t?.frame?.func ? `${t.frame.func}()` : null;
      cards.append(h("div", { class: "card", style: c.id === S.selectedCpu ? "border-color: var(--accent)" : "", onclick: () => { S.selectedCpu = c.id; emit("cpu-selected"); } },
        h("div", { class: "row" }, h("b", {}, `CPU ${c.id}`), p ? stateBadge("RUNNING") : h("span", { class: "badge st-UNUSED" }, "scheduler")),
        h("div", { class: "kv", style: "margin-top:6px" },
          h("span", {}, "running"), h("span", {}, p ? `${p.name} (pid ${p.pid})` : "no process: in scheduler()"),
          where ? [h("span", {}, "at"), h("span", { class: "mono" }, where)] : null,
          h("span", {}, isRiscv() ? "noff / intena" : "ncli / intena"), h("span", { class: "mono" }, `${c.ncli ?? "?"} / ${c.intena ? "on" : "off"}`),
        )));
    }
    root.append(cards);

    // state machine
    root.append(h("h3", {}, "Process states"));
    root.append(fsm(procs));

    // process table
    root.append(h("h3", {}, `Process table (${procs.length} of 64 slots in use)`));
    const extraKeys = [...new Set(procs.flatMap((p) => Object.keys(p.extra || {})))];
    const tbl = h("table", {},
      h("tr", {}, ["PID", "Name", "State", "CPU", "Parent", "Size", "Waiting on", "Files", ...extraKeys].map((c) => h("th", {}, c))));
    for (const p of procs.sort((a, b) => a.pid - b.pid)) {
      tbl.append(h("tr", { class: "click" + (p.pid === selectedPid ? " sel" : ""), title: "Click to inspect this process's page table",
        onclick: () => { selectedPid = p.pid; emit("select-pid", p.pid); emit("show-tab", "pagetable"); } },
        h("td", {}, p.pid), h("td", {}, h("b", {}, p.name), p.killed ? h("span", { class: "badge st-ZOMBIE", style: "margin-left:6px" }, "killed") : null),
        h("td", {}, stateBadge(p.state)), h("td", {}, p.cpu ?? ""), h("td", {}, p.parent ?? "—"),
        h("td", { class: "mono" }, `${(p.sz / 1024).toFixed(0)} KB`),
        h("td", { class: "mono", title: p.chan ? hex(p.chan) : "" }, p.chan_desc || ""),
        h("td", {}, p.nofile),
        extraKeys.map((k) => h("td", { class: "mono" }, p.extra?.[k] ?? "")),
      ));
    }
    root.append(tbl);
    if (extraKeys.length) root.append(h("div", { class: "muted", style: "margin-top:4px; font-size:12px" }, `Extra columns (${extraKeys.join(", ")}) are fields added to struct proc in this kernel.`));

    // memory
    if (snap.mem) {
      const { free_pages: f, managed_pages: m } = snap.mem;
      const used = m - f;
      root.append(h("h3", {}, "Physical memory"));
      root.append(h("div", { class: "row" },
        h("div", { style: "flex:1; height:12px; background: var(--bg3); border-radius: 6px; overflow:hidden; min-width:200px" },
          h("div", { style: `width:${(100 * used / m).toFixed(2)}%; height:100%; background: var(--accent)` })),
        h("span", { class: "mono" }, `${used} pages in use, ${f} free (${(f * 4 / 1024).toFixed(1)} MB)`),
        h("button", { class: "small", onclick: () => emit("show-tab", "physmem") }, "map →")));
    }

    // locks
    const locks = snap.locks || [];
    const held = locks.filter((l) => l.locked);
    root.append(h("h3", {}, `Spinlocks (${held.length} held of ${locks.length})`));
    const lt = h("table", {}, h("tr", {}, ["Lock", "Held by", "Acquired at (pcs)"].map((c) => h("th", {}, c))));
    for (const l of locks) {
      lt.append(h("tr", {},
        h("td", { class: "mono" }, l.name),
        h("td", {}, l.locked ? h("span", { class: "badge st-ZOMBIE" }, `CPU ${l.cpu ?? "?"}`) : h("span", { class: "muted" }, "free")),
        h("td", { class: "mono", style: "font-size:11.5px" }, l.locked ? l.pcs.map((p) => p.sym).join(" ← ") : "")));
    }
    root.append(lt);
  }
  on("snapshot", render);
  on("stopped", render);
  on("cpu-selected", render);
  on("select-pid", (pid) => { selectedPid = pid; });
  on("lens", render);
  render();
}
