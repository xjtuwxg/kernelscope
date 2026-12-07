// Shared state, server connection, and small helpers used by every view.

export const S = {
  state: "connecting", detail: "", profile: null, files: [], stop: null, snapshot: null,
  crash: null, events: [], breakpoints: [], trace: [], traceAvailable: [], syscallNames: {},
  userFaults: [], selectedCpu: 0, prevRegs: {},
  lens: null, lensAvailable: [], lensNotes: [], features: {},
  recording: null, replay: null, fileGroups: [], bootStops: [], bootStop: null,
};

export const featureOff = (f) => !!S.lens?.disable?.includes(f);
export const isRiscv = () => (S.profile?.name || "").includes("riscv");

const listeners = {};
export function on(type, fn) { (listeners[type] ||= []).push(fn); }
export function emit(type, data) { for (const fn of listeners[type] || []) { try { fn(data); } catch (e) { console.error(e); } } }

let ws, nextId = 1;
const pending = new Map();

export function connect() {
  ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  ws.onmessage = (ev) => {
    const m = JSON.parse(ev.data);
    if (m.type === "reply") {
      const p = pending.get(m.id);
      if (p) { pending.delete(m.id); m.ok ? p.resolve(m.result) : p.reject(new Error(m.error)); }
      return;
    }
    handle(m);
  };
  ws.onclose = () => {
    S.state = "disconnected"; S.detail = "lost connection to kscope; retrying…"; emit("state");
    setTimeout(connect, 1500);
  };
}

export function call(cmd, args = {}) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    ws.send(JSON.stringify({ id, cmd, args }));
  });
}

function handle(m) {
  switch (m.type) {
    case "hello":
      Object.assign(S, {
        profile: m.profile, state: m.state, files: m.files, stop: m.stop, snapshot: m.snapshot,
        crash: m.crash, events: m.events || [], breakpoints: m.breakpoints || [], trace: m.trace || [],
        traceAvailable: m.trace_available || [], syscallNames: m.syscall_names || {},
        lens: m.lens, lensAvailable: m.available || [], lensNotes: m.notes || [], features: m.features || {},
        userFaults: m.user_faults || [], recording: m.recording || null, replay: m.replay || null,
        detail: m.detail || "", fileGroups: m.file_groups || [], bootStops: m.boot_stops || [],
        bootStop: m.boot_stop || null,
      });
      if (m.stop?.thread) S.selectedCpu = m.stop.thread - 1;
      emit("lens");
      emit("hello", m);
      emit("replay");
      emit("state"); emit("stopped"); emit("snapshot"); emit("crash"); emit("events-reset"); emit("breakpoints"); emit("trace");
      break;
    case "reset":
      Object.assign(S, { stop: null, snapshot: null, crash: null, events: [], breakpoints: [], userFaults: [] });
      emit("reset"); emit("stopped"); emit("snapshot"); emit("crash"); emit("events-reset"); emit("breakpoints");
      break;
    case "state": S.state = m.state; S.detail = m.detail || ""; emit("state"); break;
    case "running": emit("running"); break;
    case "stopped": {
      // remember previous registers to highlight changes
      if (S.stop) for (const t of S.stop.threads || []) S.prevRegs[t.cpu] = t.regs;
      S.stop = m.stop;
      if (m.stop && m.stop.thread) S.selectedCpu = m.stop.thread - 1;
      emit("stopped");
      break;
    }
    case "snapshot": S.snapshot = m.snapshot; emit("snapshot"); break;
    case "crash": S.crash = m.crash; emit("crash"); break;
    case "user-fault": S.userFaults.unshift(m.fault); S.userFaults.length = Math.min(S.userFaults.length, 20); emit("crash"); break;
    case "console": emit("console", m.data); break;
    case "events": {
      S.events.push(...m.events);
      if (S.events.length > 30000) S.events.splice(0, S.events.length - 20000);
      emit("events", m.events);
      break;
    }
    case "breakpoints": S.breakpoints = m.list; emit("breakpoints"); break;
    case "recording": S.recording = m.recording; emit("recording", m); break;
    case "trace": S.trace = m.groups; emit("trace"); break;
    case "lens":
      Object.assign(S, { lens: m.lens, lensAvailable: m.available || [], lensNotes: m.notes || [], features: m.features || S.features });
      emit("lens");
      break;
  }
}

// ---------------------------------------------------------------- helpers
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "html") el.innerHTML = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export const hex = (n, pad = 0) => n == null ? "—" : "0x" + BigInt.asUintN(64, BigInt(n)).toString(16).padStart(pad, "0");
export const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

export function flags(str) {
  return h("span", {}, (str || "").split(" ").filter(Boolean).map((f) => h("span", { class: `flag ${f}` }, f)));
}

let toastTimer;
export function toast(msg, err = false) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.className = "show" + (err ? " err" : "");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.className = ""), err ? 4500 : 2200);
}

export function tooltip(ev, text) {
  const t = document.getElementById("tooltip");
  if (!text) { t.style.display = "none"; return; }
  t.textContent = text; t.style.display = "block";
  const x = Math.min(ev.clientX + 14, window.innerWidth - t.offsetWidth - 8);
  const y = Math.min(ev.clientY + 14, window.innerHeight - t.offsetHeight - 8);
  t.style.left = x + "px"; t.style.top = y + "px";
}

export function stateBadge(st) { return h("span", { class: `badge st-${st}` }, st); }

export function procByPid(pid) { return (S.snapshot?.procs || []).find((p) => p.pid === pid); }

export function goToSource(file, line) { emit("goto", { file, line: Number(line) }); }

export function bigVal(v) { // regs come as hex strings; keep as BigInt
  try { return BigInt(v); } catch { return null; }
}
