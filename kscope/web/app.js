// kscope web UI entry point: top bar, source view, console, tabs.
import { S, on, emit, call, connect, h, toast, featureOff } from "./core.js";
import { initOverview } from "./views/overview.js";
import { initCpu } from "./views/cpu.js";
import { initPageTable } from "./views/pagetable.js";
import { initPhysMem } from "./views/physmem.js";
import { initTimeline } from "./views/timeline.js";
import { initCrash } from "./views/crash.js";
import { initFs } from "./views/fs.js";
import { initUserStack } from "./views/userstack.js";

const $ = (s) => document.querySelector(s);

// ================================================================ top bar
function renderState() {
  const pill = $("#state-pill");
  let st = S.state;
  let label = st;
  if (st === "stopped" && S.crash?.kind === "panic") { st = "panic"; label = "kernel panic"; }
  if (S.crash?.kind === "triple-fault") { st = "panic"; label = "triple fault"; }
  pill.className = "pill " + st;
  pill.textContent = label;
  let detail = S.detail || "";
  if (S.state === "stopped" && S.stop) {
    const f = S.stop.frame || {};
    const where = f.func ? `${f.func}()${f.file ? ` at ${f.file}:${f.line}` : ""}` : (f.addr || "");
    const why = { "breakpoint-hit": "breakpoint", "end-stepping-range": "step", "function-finished": "finish",
                  "signal-received": "paused", "kernel-panic": "panic", "triple-fault": "triple fault",
                  "entered-user-mode": "entered user mode" }[S.stop.reason] || S.stop.reason;
    const me = S.stop.threads?.find((t) => t.id === S.stop.thread);
    detail = `${why} · CPU ${S.stop.thread - 1}${me?.user ? " (user mode)" : ""} · ${where}`;
  }
  $("#detail").textContent = detail;
  const stopped = S.state === "stopped";
  for (const b of document.querySelectorAll("#topbar [data-act]")) {
    b.disabled = b.dataset.act === "pause" ? S.state !== "running" : !stopped;
  }
  $("#restart").disabled = ["building", "booting", "connecting", "disconnected"].includes(S.state);
  const live = !S.replay;
  $("#topbar .controls").classList.toggle("replaying", !live);
  if (!live) detail = `${S.replay.file} · ${detail}`;
  if (S.profile) $("#profile-title").textContent = S.profile.title;
  document.title = `kscope · ${label}`;
}

function renderCpuSelect() {
  const sel = $("#cpu-select");
  const n = S.stop?.threads?.length || S.snapshot?.cpus?.length || 1;
  if (sel.options.length !== n) {
    sel.innerHTML = "";
    for (let i = 0; i < n; i++) sel.append(h("option", { value: i }, i));
  }
  sel.value = S.selectedCpu;
}

async function act(action) {
  try { await call("run", { action, thread: S.selectedCpu + 1 }); }
  catch (e) { toast(e.message, true); }
}

function initTopbar() {
  for (const b of document.querySelectorAll("#topbar [data-act]")) b.onclick = () => act(b.dataset.act);
  $("#restart").onclick = () => { call("restart"); toast("Rebuilding and rebooting…"); };
  $("#cpu-select").onchange = (e) => { S.selectedCpu = Number(e.target.value); emit("cpu-selected"); };
  on("state", renderState); on("stopped", renderState); on("crash", renderState);
  on("stopped", renderCpuSelect); on("snapshot", renderCpuSelect); on("cpu-selected", renderCpuSelect);
  document.addEventListener("keydown", (e) => {
    if (e.target.matches("input, select, #console")) return;
    if (S.replay) return;
    const map = { F5: "continue", F6: "pause", F7: "to_user", F10: "next", F11: e.shiftKey ? "finish" : "step" };
    if (map[e.key]) { e.preventDefault(); act(map[e.key]); }
  });
  initRecord();
}

// ================================================================ recording
function initRecord() {
  const b = $("#record");
  const render = () => {
    const r = S.recording;
    b.classList.toggle("rec-on", !!r);
    b.textContent = r ? "■ Stop recording" : "● Record";
    b.disabled = !!S.replay || ["building", "booting", "connecting", "disconnected"].includes(S.state);
  };
  b.onclick = async () => {
    try { await call("record", { on: !S.recording }); }
    catch (e) { toast(e.message, true); }
  };
  on("recording", (m) => {
    render();
    if (m?.saved) {
      const s = m.saved;
      const t = document.getElementById("toast");
      t.innerHTML = "";
      t.append(`Recording saved: ${s.stops} stops, ${(s.bytes / 1e6).toFixed(1)} MB of state. `);
      if (s.download) t.append(h("a", { href: s.download, download: s.name }, "Download " + s.name));
      else t.append(s.path);
      t.append(h("div", { class: "muted", style: "font-size:11px" }, "Open it anywhere with: kscope replay " + s.name));
      t.className = "show";
      setTimeout(() => (t.className = ""), 12000);
    } else if (S.recording) toast("Recording: memory is saved at every stop");
  });
  on("state", render); on("hello", render);
}

// ================================================================ replay
function initReplay() {
  const bar = $("#replaybar"), slider = $("#rb-slider"), label = $("#rb-label"), mem = $("#rb-mem"), play = $("#rb-play");
  let timer = null;
  const seek = async (i) => { try { await call("seek", { index: i }); } catch (e) { toast(e.message, true); } };
  const step = async (action) => {
    const r = S.replay; if (!r) return;
    if (action === "first") return seek(0);
    if (action === "last") return seek(r.moments.length - 1);
    try { await call("run", { action }); } catch (e) { toast(e.message, true); }
  };
  const stopPlay = () => { clearInterval(timer); timer = null; play.textContent = "▶ Play"; };
  play.onclick = () => {
    if (timer) return stopPlay();
    play.textContent = "❚❚ Pause";
    timer = setInterval(() => {
      const r = S.replay;
      if (!r || r.cursor >= r.moments.length - 1) return stopPlay();
      step("forward");
    }, 900);
  };
  for (const b of bar.querySelectorAll("[data-seek]")) b.onclick = () => { stopPlay(); step(b.dataset.seek); };
  slider.oninput = () => { const m = S.replay?.moments[Number(slider.value)]; if (m) label.textContent = describe(Number(slider.value), m); };
  slider.onchange = () => { stopPlay(); seek(Number(slider.value)); };
  const describe = (i, m) => `${i + 1}/${S.replay.moments.length} · t=${m.t.toFixed(1)}s · ${m.label}`;
  const render = () => {
    const r = S.replay;
    bar.hidden = !r;
    document.body.classList.toggle("replay", !!r);
    if (!r) return;
    slider.max = r.moments.length - 1;
    slider.value = r.cursor;
    label.textContent = describe(r.cursor, r.moments[r.cursor]);
    mem.textContent = r.memory?.text || "";
    mem.className = r.memory?.available && !r.memory.fresh ? "stale" : "muted";
    // tick marks for stops
    const stops = r.moments.map((m, i) => [m, i]).filter(([m]) => m.kind !== "running");
    slider.style.setProperty("--ticks", stops.length);
  };
  on("replay", render);
  document.addEventListener("keydown", (e) => {
    if (!S.replay || e.target.matches("input:not([type=range]), select, #console")) return;
    const map = { ArrowLeft: "back", ArrowRight: "forward", PageUp: "back_stop", PageDown: "continue", Home: "first", End: "last" };
    if (map[e.key]) { e.preventDefault(); stopPlay(); step(map[e.key]); }
    else if (e.key === " ") { e.preventDefault(); play.onclick(); }
  });
}

// ================================================================ source
const KW = new Set("if else for while do return break continue switch case default goto sizeof struct union enum typedef static extern const volatile inline register".split(" "));
const TY = new Set("int char void uint uchar ushort uint64 addr_t long unsigned short signed pde_t pte_t pml4e_t pdpe_t".split(" "));

function highlight(line) {
  if (/^\s*#/.test(line)) return `<span class="tk-pp">${escapeHtml(line)}</span>`;
  let out = "", i = 0;
  const re = /(\/\/.*$|\/\*.*?(\*\/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b0x[0-9a-fA-F]+\b|\b\d+\b|\b[A-Za-z_]\w*\b)/g;
  let m;
  while ((m = re.exec(line))) {
    out += escapeHtml(line.slice(i, m.index));
    const t = m[0];
    let cls = null;
    if (t.startsWith("//") || t.startsWith("/*")) cls = "tk-com";
    else if (t[0] === '"' || t[0] === "'") cls = "tk-str";
    else if (/^\d|^0x/.test(t)) cls = "tk-num";
    else if (KW.has(t)) cls = "tk-kw";
    else if (TY.has(t)) cls = "tk-ty";
    out += cls ? `<span class="${cls}">${escapeHtml(t)}</span>` : escapeHtml(t);
    i = m.index + t.length;
  }
  return out + escapeHtml(line.slice(i));
}
const escapeHtml = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

const src = { file: null, lines: [], cache: new Map() };

async function openFile(file, line = null, flash = false) {
  if (!file) return;
  if (!src.cache.has(file)) {
    try { src.cache.set(file, (await call("source", { file })).text.split("\n")); }
    catch (e) { toast(`cannot open ${file}: ${e.message}`, true); return; }
  }
  if (src.file !== file) {
    src.file = file;
    src.lines = src.cache.get(file);
    const box = $("#source");
    box.innerHTML = src.lines.map((l, i) =>
      `<div class="line" data-n="${i + 1}"><span class="gut">${i + 1}</span><span class="txt">${highlight(l)}</span></div>`).join("");
    $("#source-title").textContent = file;
  }
  decorate();
  if (line) {
    const el = $(`#source .line[data-n="${line}"]`);
    if (el) el.scrollIntoView({ block: "center", behavior: flash ? "smooth" : "auto" });
  }
}

function decorate() {
  const box = $("#source");
  for (const el of box.querySelectorAll(".line.cur, .line.bp, .line.othercpu, .line.crashline")) el.classList.remove("cur", "bp", "othercpu", "crashline");
  const o = S.crash?.kind === "panic" ? S.crash.origin : S.crash?.kind === "triple-fault" ? S.crash.cpus?.[0] : null;
  if (o?.file === src.file && o.line) box.querySelector(`.line[data-n="${o.line}"]`)?.classList.add("crashline");
  for (const b of S.breakpoints) {
    if (b.file === src.file && b.line) box.querySelector(`.line[data-n="${b.line}"]`)?.classList.add("bp");
  }
  if (S.state === "stopped" && S.stop?.threads) {
    for (const t of S.stop.threads) {
      const f = t.frame || {};
      if (f.file !== src.file || !f.line) continue;
      box.querySelector(`.line[data-n="${f.line}"]`)?.classList.add(t.cpu === S.selectedCpu ? "cur" : "othercpu");
    }
  }
}

function frameOfSelected() {
  const t = S.stop?.threads?.find((t) => t.cpu === S.selectedCpu);
  return t?.frame;
}

function initSource() {
  $("#source").addEventListener("click", async (e) => {
    const gut = e.target.closest(".gut");
    if (!gut) return;
    const n = Number(gut.parentElement.dataset.n);
    const existing = S.breakpoints.find((b) => b.file === src.file && b.line === n);
    try {
      if (existing) await call("unbreak", { number: existing.number });
      else await call("break", { location: `${src.file}:${n}` });
    } catch (err) { toast(err.message, true); }
  });
  const ff = $("#file-filter");
  on("hello", () => {
    $("#file-list").replaceChildren(...S.files.map((f) => h("option", { value: f })));
    if (!src.file) openFile(frameOfSelected()?.file || "main.c");
  });
  ff.addEventListener("change", () => { if (S.files.includes(ff.value)) { openFile(ff.value); ff.value = ""; } });
  ff.addEventListener("keydown", (e) => { if (e.key === "Enter" && S.files.includes(ff.value)) { openFile(ff.value); ff.value = ""; } });
  const bi = $("#break-input");
  bi.addEventListener("keydown", async (e) => {
    if (e.key !== "Enter" || !bi.value.trim()) return;
    try { const b = await call("break", { location: bi.value.trim() }); toast(`breakpoint ${b.number} at ${b.func || ""} ${b.file}:${b.line}`); bi.value = ""; }
    catch (err) { toast(err.message, true); }
  });
  on("stopped", () => {
    const o = S.crash?.kind === "panic" ? S.crash.origin : null;
    if (o?.file && S.files.includes(o.file)) { openFile(o.file, o.line); return; }
    const f = frameOfSelected();
    if (f?.file && S.files.includes(f.file)) openFile(f.file, f.line);
    else decorate();
  });
  on("cpu-selected", () => { const f = frameOfSelected(); if (f?.file) openFile(f.file, f.line); else decorate(); });
  on("breakpoints", decorate);
  on("crash", decorate);
  on("running", decorate);
  on("state", decorate);
  on("goto", ({ file, line }) => { if (file && S.files.includes(file)) openFile(file, line, true); else toast(`${file || "this frame"} has no kernel source`, true); });
  on("reset", () => src.cache.clear());
}

// ================================================================ console
const con = { text: "", el: null, maxLen: 120000 };

function appendConsole(data) {
  // interpret backspaces from xv6's echo ("\b \b") and carriage returns
  for (const ch of data) {
    if (ch === "\b") con.text = con.text.slice(0, -1);
    else if (ch === "\r") continue;
    else con.text += ch;
  }
  if (con.text.length > con.maxLen) con.text = con.text.slice(-con.maxLen * 0.8);
  renderConsole();
}

let conRaf = 0;
function renderConsole() {
  if (conRaf) return;
  conRaf = requestAnimationFrame(() => {
    conRaf = 0;
    const el = con.el;
    const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
    // dim kscope's own messages
    el.innerHTML = con.text.split("\n").map((l) => l.startsWith("[kscope]") ? `<span class="ks">${escapeHtml(l)}</span>` : escapeHtml(l)).join("\n")
      + (document.activeElement === el ? `<span class="cursor"> </span>` : "");
    if (atBottom) el.scrollTop = el.scrollHeight;
  });
}

function initConsole() {
  con.el = $("#console");
  on("hello", (m) => { con.text = ""; appendConsole(m.console || ""); });
  on("reset", () => { con.text = ""; renderConsole(); });
  on("console", appendConsole);
  con.el.addEventListener("focus", renderConsole);
  con.el.addEventListener("blur", renderConsole);
  con.el.addEventListener("keydown", (e) => {
    let data = null;
    if (e.ctrlKey && e.key.length === 1) {
      const c = e.key.toUpperCase().charCodeAt(0);
      if (c >= 64 && c <= 95) data = String.fromCharCode(c - 64);
      if (e.key === "c" && window.getSelection().toString()) return; // allow copy
    } else if (e.key === "Enter") data = "\n";
    else if (e.key === "Backspace") data = "\x7f";
    else if (e.key === "Tab") data = "\t";
    else if (e.key.length === 1 && !e.metaKey) data = e.key;
    if (data != null) { e.preventDefault(); call("console", { data }); }
  });
  con.el.addEventListener("paste", (e) => { e.preventDefault(); call("console", { data: e.clipboardData.getData("text") }); });
  $("#console-clear").onclick = () => { con.text = ""; renderConsole(); };
  // splitter
  const sp = $("#splitter"), pane = $("#console-pane");
  sp.addEventListener("mousedown", (e) => {
    e.preventDefault();
    const startY = e.clientY, startH = pane.offsetHeight;
    const move = (ev) => { pane.style.height = Math.max(80, startH - (ev.clientY - startY)) + "px"; };
    const up = () => { removeEventListener("mousemove", move); removeEventListener("mouseup", up); };
    addEventListener("mousemove", move); addEventListener("mouseup", up);
  });
}

// ================================================================ tabs
export function showTab(name) {
  for (const b of document.querySelectorAll("#tabs button")) b.classList.toggle("active", b.dataset.tab === name);
  for (const t of document.querySelectorAll(".tab")) t.classList.toggle("active", t.id === `tab-${name}`);
  emit("tab", name);
}

function initTabs() {
  for (const b of document.querySelectorAll("#tabs button")) b.onclick = () => showTab(b.dataset.tab);
  on("show-tab", showTab);
  on("crash", () => {
    const alert = !!S.crash || S.userFaults.length > 0;
    $("#crash-tab").classList.toggle("alert", alert);
    $("#crash-tab").textContent = S.crash ? "⚠ Crash" : S.userFaults.length ? `Faults (${S.userFaults.length})` : "Crash";
  });
  let lastCrash = null;
  on("crash", () => { if (S.crash && S.crash !== lastCrash) { lastCrash = S.crash; showTab("crash"); } });
}

// ================================================================ lenses
function initLens() {
  const sel = $("#lens-select");
  let applied = undefined;
  const render = () => {
    const cur = S.lens?.id || "";
    sel.innerHTML = "";
    sel.append(h("option", { value: "" }, S.lensAvailable.length ? "none" : "none available"));
    for (const id of S.lensAvailable) sel.append(h("option", { value: id }, id));
    sel.value = cur;
    sel.disabled = !S.lensAvailable.length || !!S.replay;
    // visible tabs
    const tabs = S.lens?.tabs;
    for (const b of document.querySelectorAll("#tabs button")) {
      b.style.display = !tabs || tabs.includes(b.dataset.tab) || b.dataset.tab === "crash" ? "" : "none";
    }
    if (applied !== cur) {
      applied = cur;
      const active = document.querySelector("#tabs button.active");
      if (S.lens?.default_tab) showTab(S.lens.default_tab);
      else if (active && active.style.display === "none") showTab("overview");
    }
  };
  sel.onchange = async () => {
    try { await call("lens", { id: sel.value || null }); toast(sel.value ? `Lens: ${sel.value}` : "Lens off"); }
    catch (e) { toast(e.message, true); render(); }
  };
  on("lens", render);
}

// ================================================================ boot
initTopbar();
initSource();
initConsole();
initTabs();
initOverview($("#tab-overview"));
initCpu($("#tab-cpu"));
initPageTable($("#tab-pagetable"));
initPhysMem($("#tab-physmem"));
initTimeline($("#tab-timeline"));
initCrash($("#tab-crash"));
initFs($("#tab-fs"));
initUserStack($("#tab-userstack"));
initLens();
initReplay();
connect();
