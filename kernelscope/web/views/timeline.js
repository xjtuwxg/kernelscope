// Timeline: per-CPU lanes (which process ran where) + an strace-like event log.
import { S, on, call, h, toast, featureOff, isRiscv } from "../core.js";

const GROUP_INFO = {
  syscalls: "every system call with arguments and return value",
  switches: "every context switch (swtch)",
  traps: "exceptions such as page faults (not timer/device interrupts)",
};

function pidColor(pid) {
  const hue = (pid * 67) % 360;
  return `hsl(${hue} 65% 55%)`;
}

export function initTimeline(root) {
  let filter = "", visible = false;
  const pendingByPid = new Map();
  const lines = []; // formatted entries
  let t0 = null;

  const toggles = h("div", { class: "row" });
  const canvas = h("canvas", { id: "tl-canvas", height: 120 });
  const list = h("div", { class: "ev-list card" });
  const count = h("span", { class: "muted" });
  const filterInput = h("input", { placeholder: "filter: pid, name, or syscall", style: "width:220px",
    oninput: () => { filter = filterInput.value.trim().toLowerCase(); renderList(true); } });
  root.append(
    h("div", { class: "hint" }, "Tracing uses breakpoints that record and continue automatically. Each event pauses the VM for about a millisecond, so the kernel runs slower while tracing is on. Turn on only what you need."),
    toggles, h("h3", {}, "CPU lanes ", h("span", { class: "muted", style: "text-transform:none;letter-spacing:0" }, "(colored by process; needs 'switches'; last 10 s of traced activity)")),
    canvas, h("h3", {}, "Event log"), h("div", { class: "row" }, filterInput, count, h("span", { class: "grow" }),
      h("button", { class: "small", onclick: () => { lines.length = 0; pendingByPid.clear(); renderList(true); } }, "clear")),
    h("div", { style: "height:6px" }), list);

  function renderToggles() {
    toggles.innerHTML = "";
    toggles.append(h("b", {}, "Trace:"));
    for (const g of S.traceAvailable) {
      const on_ = S.trace.includes(g);
      const off = featureOff(`timeline.${g}`);
      toggles.append(h("button", { class: on_ ? "on" : "", disabled: off && !on_, title: off ? "turned off by the current lens" : GROUP_INFO[g] || "", onclick: async () => {
        try { await call("trace", { group: g, on: !on_ }); } catch (e) { toast(e.message, true); }
      } }, `${on_ ? "■" : "□"} ${g}`));
    }
  }

  const fmtArgs = (a) => (a || []).map((x) => typeof x === "string" ? x : x > 0xffff ? "0x" + x.toString(16) : String(x)).join(", ");

  function ingest(evs) {
    for (const e of evs) {
      if (t0 == null) t0 = e.t;
      const t = (e.t - t0).toFixed(3).padStart(8);
      const who = `pid ${String(e.pid ?? "-").padEnd(3)} ${(e.name || "").padEnd(8)}`;
      if (e.kind === "syscall") {
        const entry = { kind: "syscall", t, cpu: e.cpu, pid: e.pid, name: e.name, text: `${e.sys}(${fmtArgs(e.args)})`, ret: null, who };
        pendingByPid.set(e.pid, entry);
        lines.push(entry);
      } else if (e.kind === "sysret") {
        const p = pendingByPid.get(e.pid);
        if (p) { p.ret = e.ret; pendingByPid.delete(e.pid); }
      } else if (e.kind === "switch") {
        lines.push({ kind: "switch", t, cpu: e.cpu, pid: e.pid, name: e.name, who,
          text: e.direction === "in" ? `→ scheduled on CPU ${e.cpu}` : `← leaves CPU ${e.cpu} (${(e.state || "").toLowerCase()})` });
      } else if (e.kind === "trap") {
        lines.push({ kind: "trap", t, cpu: e.cpu, pid: e.pid, name: e.name, who,
          text: isRiscv()
            ? `scause ${e.trapno} sepc 0x${(e.rip ?? 0).toString(16)} stval 0x${(e.cr2 ?? 0).toString(16)} ${e.user ? "(user)" : "(kernel)"}`
            : `trap ${e.trapno} err ${e.err} rip 0x${(e.rip ?? 0).toString(16)} cr2 0x${(e.cr2 ?? 0).toString(16)} ${e.user ? "(user)" : "(kernel)"}` });
      } else if (e.kind === "trace-error") {
        lines.push({ kind: "trap", t, cpu: e.cpu, who: "", text: `trace error in ${e.group}: ${e.error}` });
      }
    }
    if (lines.length > 20000) lines.splice(0, lines.length - 15000);
  }

  let listRaf = 0;
  function renderList(force = false) {
    if (!visible && !force) return;
    if (listRaf) return;
    listRaf = requestAnimationFrame(() => {
      listRaf = 0;
      const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 40;
      const match = (l) => !filter || `${l.pid} ${l.name} ${l.text}`.toLowerCase().includes(filter);
      const shown = [];
      for (let i = lines.length - 1; i >= 0 && shown.length < 600; i--) if (match(lines[i])) shown.push(lines[i]);
      shown.reverse();
      list.innerHTML = "";
      for (const l of shown) {
        const ret = l.kind === "syscall" ? (l.ret == null ? h("span", { class: "muted" }, " …") : h("span", { class: l.ret < 0 ? "ret-err" : "" }, ` = ${l.ret}`)) : null;
        list.append(h("div", { class: `ev ${l.kind}` }, `${l.t}  cpu${l.cpu ?? "?"}  ${l.who}  ${l.text}`, ret));
      }
      if (!shown.length) list.append(h("div", { class: "muted" }, S.trace.length ? "No events yet. Run something in the console." : "Turn on a trace group above, then run a command in the console."));
      count.textContent = `${lines.length} events`;
      if (atBottom || force) list.scrollTop = list.scrollHeight;
      drawLanes();
    });
  }

  function drawLanes() {
    const ncpu = Math.max(1, S.snapshot?.cpus?.length || 1);
    const dpr = devicePixelRatio || 1;
    const W = canvas.clientWidth || 600, laneH = 26, H = ncpu * laneH + 22;
    canvas.width = W * dpr; canvas.height = H * dpr; canvas.style.height = H + "px";
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);
    const evs = S.events;
    if (!evs.length) return;
    const tEnd = evs[evs.length - 1].t, tStart = tEnd - 10;
    const X = (t) => 60 + (W - 70) * (t - tStart) / 10;
    ctx.font = "11px ui-monospace, monospace";
    const fg = getComputedStyle(document.body).getPropertyValue("--muted");
    for (let c = 0; c < ncpu; c++) {
      ctx.fillStyle = fg; ctx.fillText(`CPU ${c}`, 6, c * laneH + 17);
    }
    const running = new Map(); // cpu -> {pid, name, t}
    const seg = (cpu, r, tEndSeg) => {
      if (tEndSeg < tStart) return;
      const x1 = X(Math.max(r.t, tStart)), x2 = X(tEndSeg);
      ctx.fillStyle = pidColor(r.pid);
      ctx.fillRect(x1, cpu * laneH + 4, Math.max(1, x2 - x1), laneH - 8);
      if (x2 - x1 > 40) { ctx.fillStyle = "#111"; ctx.fillText(`${r.name} ${r.pid}`, x1 + 3, cpu * laneH + 17); }
    };
    for (const e of evs) {
      if (e.t < tStart - 30) continue;
      if (e.kind === "switch") {
        if (e.direction === "in") running.set(e.cpu, { pid: e.pid, name: e.name, t: e.t });
        else { const r = running.get(e.cpu); if (r) seg(e.cpu, r, e.t); running.delete(e.cpu); }
      } else if (e.kind === "syscall" && e.t >= tStart) {
        ctx.fillStyle = fg; ctx.fillRect(X(e.t), e.cpu * laneH + 1, 1, 4);
      } else if (e.kind === "trap" && e.t >= tStart) {
        ctx.fillStyle = "#f2555a"; ctx.fillRect(X(e.t) - 1, e.cpu * laneH + 1, 3, laneH - 2);
      }
    }
    for (const [cpu, r] of running) seg(cpu, r, tEnd);
    ctx.fillStyle = fg;
    ctx.fillText("−10 s", 60, H - 4); ctx.fillText("latest", W - 50, H - 4);
  }

  on("trace", renderToggles);
  on("lens", renderToggles);
  on("hello", renderToggles);
  on("events-reset", () => { lines.length = 0; pendingByPid.clear(); t0 = null; ingest(S.events); renderList(true); });
  on("events", (evs) => { ingest(evs); renderList(); });
  on("tab", (t) => { visible = t === "timeline"; if (visible) renderList(true); });
  renderToggles();
}
