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
                  "entered-user-mode": "entered user mode", boot: "boot stop" }[S.stop.reason] || S.stop.reason;
    const me = S.stop.threads?.find((t) => t.id === S.stop.thread);
    const mode = me?.mode && me.mode.name !== "Long mode" && me.mode.name !== "Supervisor mode" ? ` (${me.mode.name.toLowerCase()})` : "";
    detail = `${why} · CPU ${S.stop.thread - 1}${me?.user ? " (user mode)" : mode} · ${where}${S.stop.note ? " · " + S.stop.note : ""}`;
  }
  $("#detail").textContent = detail;
  const stopped = S.state === "stopped";
  for (const b of document.querySelectorAll("#topbar [data-act]")) {
    b.disabled = b.dataset.act === "pause" ? S.state !== "running" : !stopped;
  }
  const busy = ["building", "booting", "connecting", "disconnected"].includes(S.state);
  $("#restart").disabled = busy;
  $("#restart").textContent = ["off", "exited", "error", "idle"].includes(S.state) ? "⟲ Build & boot" : "⟲ Rebuild & reboot";
  $("#poweroff").disabled = busy || S.state === "off";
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
  const bs = $("#boot-stop");
  $("#restart").onclick = async () => {
    try { await call("restart", { stop_at: bs.value || null }); toast(bs.value ? `Rebuilding; the boot will stop at ${bs.selectedOptions[0].textContent}` : "Rebuilding and rebooting…"); }
    catch (e) { toast(e.message, true); }
  };
  $("#poweroff").onclick = async () => { try { await call("poweroff"); } catch (e) { toast(e.message, true); } };
  bs.onchange = () => { try { localStorage.setItem("kscope:boot-stop", bs.value); } catch { /* ignore */ } };
  on("hello", () => {
    const want = bs.value || localStorage.getItem("kscope:boot-stop") || S.bootStop || "";
    bs.replaceChildren(h("option", { value: "" }, "nothing (run)"),
      ...(S.bootStops || []).map((b) => h("option", { value: b.id }, b.label)));
    bs.value = [...bs.options].some((o) => o.value === want) ? want : "";
    bs.disabled = !!S.replay;
  });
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
    b.disabled = !!S.replay || ["building", "booting", "connecting", "disconnected", "off"].includes(S.state);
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
// Tabs for open files, a file tree grouped by role (boot, kernel, headers,
// user), Ctrl/Cmd+click to go to a definition, and back/forward history.
const KW = new Set("if else for while do return break continue switch case default goto sizeof struct union enum typedef static extern const volatile inline register".split(" "));
const TY = new Set("int char void uint uchar ushort uint64 uint32 uint16 uint8 addr_t long unsigned short signed pde_t pte_t pml4e_t pdpe_t pagetable_t".split(" "));
const ASM_DIRECTIVE = /^\s*#\s*(include|define|undef|if|ifdef|ifndef|else|elif|endif|error|pragma)\b/;

function highlight(line, asm) {
  if (asm && /^\s*#/.test(line) && !ASM_DIRECTIVE.test(line)) return `<span class="tk-com">${escapeHtml(line)}</span>`;
  if (/^\s*#/.test(line)) return `<span class="tk-pp">${escapeHtml(line)}</span>`;
  let out = "", i = 0;
  const re = asm
    ? /(#.*$|\/\/.*$|\/\*.*?(\*\/|$)|"(?:\\.|[^"\\])*"|\$?\b0x[0-9a-fA-F]+\b|\$?\b\d+\b|%\w+|\b[A-Za-z_.][\w.]*\b)/g
    : /(\/\/.*$|\/\*.*?(\*\/|$)|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b0x[0-9a-fA-F]+\b|\b\d+\b|\b[A-Za-z_]\w*\b)/g;
  let m;
  while ((m = re.exec(line))) {
    out += escapeHtml(line.slice(i, m.index));
    const t = m[0];
    let cls = null;
    if (t.startsWith("//") || t.startsWith("/*") || (asm && t[0] === "#")) cls = "tk-com";
    else if (t[0] === '"' || t[0] === "'") cls = "tk-str";
    else if (/^\$?(\d|0x)/.test(t)) cls = "tk-num";
    else if (asm && t[0] === "%") cls = "tk-ty";
    else if (asm && t[0] === ".") cls = "tk-pp";
    else if (KW.has(t)) cls = "tk-kw";
    else if (TY.has(t)) cls = "tk-ty";
    out += cls ? `<span class="${cls}">${escapeHtml(t)}</span>` : escapeHtml(t);
    i = m.index + t.length;
  }
  return out + escapeHtml(line.slice(i));
}
const escapeHtml = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

const src = { file: null, lines: [], cache: new Map(), tabs: [], scroll: new Map(), back: [], fwd: [] };
const MAX_TABS = 12;
const store = {
  key: (k) => `kscope:${S.profile?.src || ""}:${k}`,
  get(k, d) { try { const v = localStorage.getItem(this.key(k)); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem(this.key(k), JSON.stringify(v)); } catch { /* private mode */ } },
};
const baseName = (f) => f.split("/").pop();
const execFiles = () => new Set((S.state === "stopped" ? S.stop?.threads || [] : []).map((t) => t.frame?.file).filter(Boolean));

async function openFile(file, line = null, flash = false, opts = {}) {
  if (!file) return;
  if (!src.cache.has(file)) {
    try { src.cache.set(file, (await call("source", { file })).text.split("\n")); }
    catch (e) { toast(`cannot open ${file}: ${e.message}`, true); return; }
  }
  const box = $("#source");
  if (opts.history && src.file && (src.file !== file || line)) {
    src.back.push({ file: src.file, top: box.scrollTop }); src.fwd = [];
    if (src.back.length > 100) src.back.shift();
  }
  if (src.file !== file) {
    if (src.file) src.scroll.set(src.file, box.scrollTop);
    src.file = file;
    src.lines = src.cache.get(file);
    const asm = /\.[sS]$/.test(file);
    box.innerHTML = src.lines.map((l, i) =>
      `<div class="line" data-n="${i + 1}"><span class="gut">${i + 1}</span><span class="txt">${highlight(l, asm)}</span></div>`).join("");
    $("#source-title").textContent = file;
    if (!line) box.scrollTop = src.scroll.get(file) || 0;
  }
  addTab(file);
  decorate();
  if (line) {
    const el = $(`#source .line[data-n="${line}"]`);
    if (el) {
      el.scrollIntoView({ block: "center", behavior: flash ? "smooth" : "auto" });
      if (flash) { el.classList.add("flash"); setTimeout(() => el.classList.remove("flash"), 1200); }
    }
  }
}

function addTab(file) {
  const i = src.tabs.indexOf(file);
  if (i < 0) {
    src.tabs.push(file);
    if (src.tabs.length > MAX_TABS) {  // close the oldest tab that is not in use
      const busy = execFiles();
      const victim = src.tabs.find((f) => f !== file && !busy.has(f));
      if (victim) src.tabs.splice(src.tabs.indexOf(victim), 1);
    }
  }
  store.set("tabs", src.tabs);
  store.set("file", file);
  renderTabs();
  renderTree();
}

function closeTab(file) {
  const i = src.tabs.indexOf(file);
  if (i < 0) return;
  src.tabs.splice(i, 1);
  store.set("tabs", src.tabs);
  if (src.file === file) {
    const next = src.tabs[Math.min(i, src.tabs.length - 1)];
    if (next) openFile(next);
    else { src.file = null; $("#source").innerHTML = ""; $("#source-title").textContent = ""; renderTree(); }
  }
  renderTabs();
}

function renderTabs() {
  const bar = $("#src-tabs");
  const busy = execFiles();
  const names = src.tabs.map(baseName);
  bar.replaceChildren(...src.tabs.map((f, i) => {
    const dup = names.filter((n) => n === names[i]).length > 1;
    const tab = h("div", { class: `stab${f === src.file ? " active" : ""}${busy.has(f) ? " exec" : ""}`, title: f },
      busy.has(f) ? h("span", { class: "stab-mark" }, "▶") : null,
      dup ? f : names[i],
      h("span", { class: "x", title: "Close" }, "×"));
    tab.onclick = (e) => { if (e.target.classList.contains("x")) closeTab(f); else openFile(f); };
    tab.onauxclick = (e) => { if (e.button === 1) { e.preventDefault(); closeTab(f); } };
    return tab;
  }));
  bar.querySelector(".stab.active")?.scrollIntoView({ block: "nearest", inline: "nearest" });
  $("#nav-back").disabled = !src.back.length;
  $("#nav-fwd").disabled = !src.fwd.length;
}

function renderTree() {
  const list = $("#tree-list");
  if (!list || $("#file-tree").hidden) return;
  const q = $("#tree-filter").value.trim().toLowerCase();
  const busy = execFiles();
  const bps = new Set(S.breakpoints.map((b) => b.file).filter(Boolean));
  const groups = S.fileGroups?.length ? S.fileGroups : [{ title: "Files", files: S.files }];
  const closed = store.get("closed-groups", {});
  list.replaceChildren(...groups.map((g) => {
    const files = g.files.filter((f) => !q || f.toLowerCase().includes(q));
    if (!files.length) return null;
    const det = h("details", { open: q || !closed[g.title] },
      h("summary", {}, g.title, h("span", { class: "muted" }, ` ${files.length}`)),
      files.map((f) => h("div", {
        class: `ft-file${f === src.file ? " active" : ""}${busy.has(f) ? " exec" : ""}`, title: f,
        onclick: () => openFile(f, null, false, { history: true }),
      }, h("span", { class: "ft-mark" }, busy.has(f) ? "▶" : bps.has(f) ? "●" : ""), baseName(f))));
    det.addEventListener("toggle", () => { if (!q) { closed[g.title] = !det.open; store.set("closed-groups", closed); } });
    return det;
  }).filter(Boolean));
}

function decorate() {
  const box = $("#source");
  for (const el of box.querySelectorAll(".line.cur, .line.bp, .line.bp-pending, .line.othercpu, .line.crashline")) el.classList.remove("cur", "bp", "bp-pending", "othercpu", "crashline");
  const o = S.crash?.kind === "panic" ? S.crash.origin : S.crash?.kind === "triple-fault" ? S.crash.cpus?.[0] : null;
  if (o?.file === src.file && o.line) box.querySelector(`.line[data-n="${o.line}"]`)?.classList.add("crashline");
  for (const b of S.breakpoints) {
    if (b.file === src.file && b.line) box.querySelector(`.line[data-n="${b.line}"]`)?.classList.add(b.pending ? "bp-pending" : "bp");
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

// ---------------------------------------------------------------- go to definition
function wordAt(x, y) {
  let node, off;
  if (document.caretPositionFromPoint) { const p = document.caretPositionFromPoint(x, y); node = p?.offsetNode; off = p?.offset; }
  else if (document.caretRangeFromPoint) { const r = document.caretRangeFromPoint(x, y); node = r?.startContainer; off = r?.startOffset; }
  if (!node || node.nodeType !== Node.TEXT_NODE) return null;
  const text = node.textContent;
  let a = off, b = off;
  while (a > 0 && /[\w.]/.test(text[a - 1])) a--;
  while (b < text.length && /[\w.]/.test(text[b])) b++;
  const w = text.slice(a, b).replace(/^\.+|\.+$/g, "");
  return /^[A-Za-z_][\w.]*$/.test(w) ? w : null;
}

async function goToDefinition(name, ev) {
  let hits;
  try { hits = await call("definition", { name }); } catch (e) { toast(e.message, true); return; }
  if (!hits.length && name.includes(".")) hits = await call("definition", { name: name.split(".").pop() });
  if (!hits.length) { toast(`no definition of ${name} found`); return; }
  // a definition in the file being read comes first
  hits.sort((a, b) => (b.file === src.file) - (a.file === src.file));
  if (hits.length === 1) return openFile(hits[0].file, hits[0].line, true, { history: true });
  const menu = $("#def-menu");
  menu.replaceChildren(h("div", { class: "muted" }, `${name}: ${hits.length} definitions`),
    ...hits.map((d) => h("div", { class: "def-item", onclick: () => { menu.hidden = true; openFile(d.file, d.line, true, { history: true }); } },
      h("b", {}, `${d.file}:${d.line}`), h("span", { class: "muted" }, ` ${d.kind}`))));
  menu.hidden = false;
  menu.style.left = Math.min(ev.clientX, innerWidth - 320) + "px";
  menu.style.top = Math.min(ev.clientY + 8, innerHeight - menu.offsetHeight - 8) + "px";
}

function navigate(dir) {
  const from = dir < 0 ? src.back : src.fwd, to = dir < 0 ? src.fwd : src.back;
  const loc = from.pop();
  if (!loc) return;
  to.push({ file: src.file, top: $("#source").scrollTop });
  openFile(loc.file).then(() => { $("#source").scrollTop = loc.top; renderTabs(); });
}

function initSource() {
  const box = $("#source");
  box.addEventListener("click", async (e) => {
    const gut = e.target.closest(".gut");
    if (!gut && (e.ctrlKey || e.metaKey)) {
      const w = wordAt(e.clientX, e.clientY);
      if (w) { e.preventDefault(); goToDefinition(w, e); }
      return;
    }
    if (!gut) return;
    const n = Number(gut.parentElement.dataset.n);
    const existing = S.breakpoints.find((b) => b.file === src.file && b.line === n);
    try {
      if (existing) await call("unbreak", { number: existing.number });
      else await call("break", { location: `${src.file}:${n}` });
    } catch (err) { toast(err.message, true); }
  });
  const menu = h("div", { id: "def-menu", hidden: true });
  document.body.append(menu);
  document.addEventListener("mousedown", (e) => { if (!menu.contains(e.target)) menu.hidden = true; });
  const ctrl = (e) => box.classList.toggle("ctrl", e.ctrlKey || e.metaKey);
  addEventListener("keydown", ctrl); addEventListener("keyup", ctrl); addEventListener("blur", () => box.classList.remove("ctrl"));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") menu.hidden = true;
    if (e.altKey && (e.key === "ArrowLeft" || e.key === "ArrowRight") && !e.target.matches("input, select, #console")) {
      e.preventDefault(); navigate(e.key === "ArrowLeft" ? -1 : 1);
    }
  });
  $("#nav-back").onclick = () => navigate(-1);
  $("#nav-fwd").onclick = () => navigate(1);
  // file tree
  const tree = $("#file-tree");
  const showTree = (on) => { tree.hidden = !on; $("#tree-toggle").classList.toggle("on", on); store.set("tree", on); renderTree(); };
  $("#tree-toggle").onclick = () => showTree(tree.hidden);
  $("#tree-filter").addEventListener("input", renderTree);
  $("#tree-filter").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { const first = $("#tree-list .ft-file"); if (first) first.click(); }
    if (e.key === "Escape") { e.target.value = ""; renderTree(); }
  });
  let first = true;
  on("hello", () => {
    if (first) {
      first = false;
      showTree(store.get("tree", innerWidth >= 1300));
      src.tabs = store.get("tabs", []).filter((f) => S.files.includes(f));
      const f = frameOfSelected()?.file;
      const start = f && S.files.includes(f) ? f : store.get("file", null);
      openFile(start && S.files.includes(start) ? start : (S.files.find((x) => baseName(x) === "main.c") || S.files[0]),
               f === start ? frameOfSelected()?.line : null);
    }
    renderTabs(); renderTree();
  });
  const bi = $("#break-input");
  bi.addEventListener("keydown", async (e) => {
    if (e.key !== "Enter" || !bi.value.trim()) return;
    try {
      const b = await call("break", { location: bi.value.trim() });
      toast(b.pending ? `breakpoint at ${b.location}: set when the kernel boots` : `breakpoint ${b.number} at ${b.func || ""} ${b.file}:${b.line}`);
      bi.value = "";
    } catch (err) { toast(err.message, true); }
  });
  on("stopped", () => {
    const o = S.crash?.kind === "panic" ? S.crash.origin : null;
    if (o?.file && S.files.includes(o.file)) { openFile(o.file, o.line); return; }
    const f = frameOfSelected();
    if (f?.file && S.files.includes(f.file)) openFile(f.file, f.line);
    else { decorate(); renderTabs(); renderTree(); }
  });
  on("cpu-selected", () => { const f = frameOfSelected(); if (f?.file) openFile(f.file, f.line); else decorate(); });
  on("breakpoints", () => { decorate(); renderTree(); });
  on("crash", decorate);
  on("running", () => { decorate(); renderTabs(); renderTree(); });
  on("state", decorate);
  on("goto", ({ file, line }) => { if (file && S.files.includes(file)) openFile(file, line, true, { history: true }); else toast(`${file || "this frame"} has no kernel source`, true); });
  on("reset", () => {  // a rebuild may have changed the sources: reload the open file
    src.cache.clear();
    const cur = src.file, top = $("#source").scrollTop;
    if (cur) { src.file = null; openFile(cur).then(() => { $("#source").scrollTop = top; }); }
  });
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
