// Physical Memory: every 4 KB frame below PHYSTOP, colored by who owns it.
import { S, on, call, h, hex, tooltip, emit } from "../core.js";

const COLORS = {
  "reserved": "#4b5563", "kernel image": "#a78bfa", "free": "#2a3646", "page table": "#e3a72f",
  "user": "#3fb950", "user (shared)": "#ff5fb0", "kernel stack": "#5aa9ff", "kernel (known)": "#22d3ee",
  "kernel (other)": "#94a3b8",
};
const COLS = 256;

export function initPhysMem(root) {
  let data = null, bytes = null, focus = null, visible = false, timer = null, busy = false;
  let compact = true, cells = [];  // compact: allocated frames only, in address order
  const canvas = h("canvas", { id: "pm-canvas" });
  const legend = h("div", { class: "legend" });
  const info = h("div", { class: "muted", style: "margin: 6px 0" });
  const detail = h("div", {});
  const auto = h("button", { class: "small on", onclick: () => { auto.classList.toggle("on"); } }, "auto-refresh");
  const modeBtn = h("button", { class: "small", onclick: () => { compact = !compact; draw(); } }, "");
  root.append(
    h("div", { class: "row" }, h("b", {}, "Physical page frames"), h("button", { class: "small", onclick: () => load() }, "↻ refresh"), auto, modeBtn,
      h("span", { class: "muted" }, "Hover a frame to see its owner. Click a legend entry to highlight it.")),
    h("div", { style: "height:8px" }), legend, info, canvas, detail);

  async function load() {
    if (busy) return;
    busy = true;
    try { data = await call("physmap"); bytes = Uint8Array.from(atob(data.map), (c) => c.charCodeAt(0)); draw(); }
    catch (e) { info.textContent = e.message; }
    finally { busy = false; }
  }

  function draw() {
    if (!data) return;
    const avail = Math.max(256, root.clientWidth - 30);
    const bg = getComputedStyle(document.body).getPropertyValue("--bg3").trim() || "#1c2430";
    // which frames to draw, in address order
    const FREE = data.kinds.indexOf("free"), RES = data.kinds.indexOf("reserved"), IMG = data.kinds.indexOf("kernel image");
    cells = [];
    for (let i = 0; i < data.npages; i++) if (!compact || (bytes[i] !== FREE && bytes[i] !== RES && bytes[i] !== IMG)) cells.push(i);
    const cols = compact ? Math.max(8, Math.floor(avail / 15)) : COLS;
    const cell = compact ? 15 : Math.max(2, Math.min(4, Math.floor(avail / COLS)));
    const rows = Math.max(1, Math.ceil(cells.length / cols));
    canvas.width = cols * cell; canvas.height = rows * cell;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = bg; ctx.fillRect(0, 0, canvas.width, canvas.height);
    const gap = cell > 2 ? (compact ? 2 : 1) : 0;
    cells.forEach((pfn, j) => {
      const kind = data.kinds[bytes[pfn]];
      ctx.globalAlpha = focus && focus !== kind ? 0.15 : 1;
      ctx.fillStyle = COLORS[kind];
      ctx.fillRect((j % cols) * cell, Math.floor(j / cols) * cell, cell - gap, cell - gap);
    });
    ctx.globalAlpha = 1;
    canvas._cell = cell; canvas._cols = cols;
    modeBtn.textContent = compact ? "show all frames" : "allocated frames only";
    legend.innerHTML = "";
    for (const k of data.kinds) {
      const n = data.counts[k] || 0;
      legend.append(h("span", { style: `cursor:pointer; ${focus && focus !== k ? "opacity:.45" : ""}`, onclick: () => { focus = focus === k ? null : k; draw(); } },
        h("span", { class: "sw", style: `background:${COLORS[k] || bg}; ${COLORS[k] ? "" : "border:1px solid var(--line)"}` }), `${k} `, h("span", { class: "muted" }, n)));
    }
    info.textContent = compact
      ? `Showing the ${cells.length} frames allocated at run time (kalloc), in physical address order, one square per 4 KB frame. Free frames, the low 1 MB, and the kernel image are hidden.`
      : `${data.npages} frames × 4 KB = ${(data.npages * 4 / 1024).toFixed(0)} MB (${hex(data.base || 0)} … PHYSTOP). One square = one frame; each row of ${COLS} frames = 1 MB. "Used" frames cluster at the end because kinit1() frees pages from low to high and kalloc() pops the most recently freed (highest) page first.`;
    renderShared();
    if (data.owners_hidden) detail.prepend(h("div", { class: "hint" }, "Frame owners are hidden by the current lens."));
  }

  function renderShared() {
    detail.innerHTML = "";
    const shared = Object.entries(data.refs || {});
    if (!shared.length) return;
    detail.append(h("h3", {}, `Frames mapped by more than one PTE (${shared.length})`));
    const t = h("table", {}, h("tr", {}, ["Frame (PA)", "Refs", "Mapped by"].map((c) => h("th", {}, c))));
    for (const [pfn, n] of shared.slice(0, 200)) {
      t.append(h("tr", {}, h("td", { class: "mono" }, hex((data.base || 0) + Number(pfn) * 4096)), h("td", {}, n),
        h("td", { class: "mono", style: "font-size:11.5px" }, (data.owners[pfn] || []).join("; "))));
    }
    detail.append(t);
  }

  canvas.addEventListener("mousemove", (e) => {
    if (!data) return;
    const r = canvas.getBoundingClientRect();
    const scale = canvas.width / r.width;
    const cell = canvas._cell;
    const cols = canvas._cols;
    const x = Math.floor((e.clientX - r.left) * scale / cell), y = Math.floor((e.clientY - r.top) * scale / cell);
    const pfn = cells[y * cols + x];
    if (x < 0 || x >= cols || pfn == null) return tooltip(e, null);
    const kind = data.kinds[bytes[pfn]];
    const owners = data.owners[pfn] || [];
    tooltip(e, `frame ${pfn}  pa ${hex((data.base || 0) + pfn * 4096)}\n${kind}${owners.length ? "\n" + owners.join("\n") : ""}${data.refs?.[pfn] ? `\nshared: ${data.refs[pfn]} PTEs map this frame` : ""}`);
  });
  canvas.addEventListener("mouseleave", (e) => tooltip(e, null));
  canvas.addEventListener("click", (e) => {
    if (!data) return;
    const r = canvas.getBoundingClientRect();
    const scale = canvas.width / r.width, cell = canvas._cell;
    const pfn = cells[Math.floor((e.clientY - r.top) * scale / cell) * canvas._cols + Math.floor((e.clientX - r.left) * scale / cell)];
    if (pfn == null) return;
    const m = (data.owners[pfn] || [])[0]?.match(/pid (\d+) va (0x[0-9a-f]+)/);
    if (m) emit("translate", { pid: Number(m[1]), va: m[2] }), emit("show-tab", "pagetable");
  });

  function schedule() {
    clearInterval(timer);
    timer = setInterval(() => { if (visible && S.state === "running" && auto.classList.contains("on")) load(); }, 1500);
  }
  on("tab", (t) => { visible = t === "physmem"; if (visible) load(); });
  on("stopped", () => { if (visible) load(); });
  on("reset", () => { data = null; });
  addEventListener("resize", () => visible && draw());
  schedule();
}
