// User Stack: one process's user stack, word by word, read through its own page table.
// Labels return addresses, saved frame pointers, and saved copies of struct trapframe
// (what signal delivery pushes), and shows where the process will resume in user mode.
import { S, on, emit, call, h, hex, toast, stateBadge } from "../core.js";

export function initUserStack(root) {
  let pid = null, view = null, error = null, busy = false, pending = false;

  const sel = h("select", { onchange: () => { pid = Number(sel.value); load(); } });
  const toUser = h("button", { title: "Continue until this process returns to user mode, then stop at its first user instruction",
    onclick: async () => {
      if (pid == null) return;
      try { await call("to_user", { pid, thread: S.selectedCpu + 1 }); toast(`Running until pid ${pid} is back in user mode…`); }
      catch (e) { toast(e.message, true); }
    } }, "▶ Run until it is in user mode");
  const refresh = h("button", { class: "small", onclick: () => load() }, "↻ refresh");
  const body = h("div", {});
  root.append(
    h("div", { class: "row" }, h("b", {}, "Process"), sel, refresh, h("span", { class: "grow" }), toUser),
    h("div", { class: "muted", style: "font-size:12px; margin-top:4px" },
      "Read through the process's own page table. Saved copies of struct trapframe are found by their contents."),
    body);

  // the process on the selected CPU, else the one we had, else the newest non-init
  function defaultPid() {
    const procs = (S.snapshot?.procs || []).filter((p) => !p.error && p.pgdir);
    const cpu = (S.snapshot?.cpus || []).find((c) => c.id === S.selectedCpu);
    if (cpu?.pid != null && procs.some((p) => p.pid === cpu.pid)) return cpu.pid;
    if (procs.some((p) => p.pid === pid)) return pid;
    const cand = procs.filter((p) => p.pid > 2).sort((a, b) => b.pid - a.pid);
    return (cand[0] || procs[0])?.pid ?? null;
  }

  function options() {
    const procs = (S.snapshot?.procs || []).filter((p) => !p.error && p.pgdir).sort((a, b) => a.pid - b.pid);
    sel.innerHTML = "";
    for (const p of procs) sel.append(h("option", { value: p.pid }, `pid ${p.pid}: ${p.name} (${p.state.toLowerCase()})`));
    if (pid != null && procs.some((p) => p.pid === pid)) sel.value = pid;
    toUser.disabled = S.state !== "stopped" || !!S.replay;
    toUser.style.display = S.replay ? "none" : "";
  }

  async function load() {
    if (pid == null) { view = null; error = null; render(); return; }
    if (busy) { pending = true; return; }
    busy = true;
    try { view = await call("userstack", { pid }); error = null; }
    catch (e) { view = null; error = e.message; }
    busy = false;
    render();
    if (pending) { pending = false; load(); }
  }

  function render() {
    options();
    body.innerHTML = "";
    if (error) { body.append(h("div", { class: "empty" }, error)); return; }
    if (!view) { body.append(h("div", { class: "empty" }, "No process selected.")); return; }
    const v = view;
    body.append(h("div", { class: "card", style: "margin-top:10px" },
      h("div", { class: "row" }, h("b", {}, `${v.name} (pid ${v.pid})`), stateBadge(v.state),
        h("span", { class: "muted" }, v.ctx_source)),
      h("div", { class: "kv mono", style: "font-size:12px; margin-top:6px" },
        "resumes at", h("span", {}, hex(v.pc), "  ", h("b", {}, v.pc_sym || "")),
        "stack pointer", h("span", {}, hex(v.sp)),
        "frame pointer", h("span", {}, v.fp != null ? hex(v.fp) : "—"),
        "symbols", h("span", {}, v.elf || h("span", { class: "muted" }, "user program not found (build it to see function names)")))));
    if (v.error) { body.append(h("div", { class: "hint" }, v.error)); return; }
    for (const n of v.notes || []) body.append(h("div", { class: "hint" }, n));

    if (v.frames?.length) {
      body.append(h("h3", {}, "User call chain"));
      const bt = h("div", { class: "bt" });
      v.frames.forEach((f, i) => bt.append(h("div", { class: "fr", title: f.where, onclick: () => f.slot && jump(f.slot) },
        h("span", { class: "muted" }, `#${i} `), h("b", {}, f.sym), h("span", { class: "muted" }, `  ${hex(f.pc)} · ${f.where}`))));
      body.append(bt);
    }
    for (const r of v.regions || []) {
      body.append(h("div", { class: "card us-region-card", style: "margin-top:8px" },
        h("b", {}, r.label), h("span", { class: "muted" }, ` at ${hex(r.start)}–${hex(r.end)}`),
        h("div", { style: "font-size:12px; margin-top:3px" }, r.detail)));
    }

    body.append(h("h3", {}, `Stack words `, h("span", { class: "muted", style: "text-transform:none;letter-spacing:0" },
      `${hex(v.lo)}–${hex(v.hi)} · higher addresses at the bottom · click an address to walk the page table`)));
    const tb = h("tbody", {});
    let lastRegion = null;
    for (const w of v.words) {
      if (w.region != null && w.region !== lastRegion) {
        const r = v.regions[w.region];
        tb.append(h("tr", { class: "us-band" }, h("td", { colspan: 5 }, "┌ ", r.label)));
      }
      lastRegion = w.region ?? null;
      const atSp = BigInt(w.addr) === BigInt(v.sp);
      const cls = ["us-row", w.free ? "us-free" : "", w.region != null ? "us-in-region" : "", atSp ? "us-sp" : "",
        w.tags.includes("ret") ? "us-ret" : "", w.tags.includes("saved fp") ? "us-fp" : ""].join(" ");
      const tr = h("tr", { class: cls, "data-addr": hex(w.addr) },
        h("td", { class: "mono" }, h("a", { href: "#", title: "walk the page table for this address", onclick: (e) => {
          e.preventDefault(); emit("translate", { pid: v.pid, va: hex(w.addr) }); emit("show-tab", "pagetable");
        } }, hex(w.addr))),
        h("td", { class: "mono muted" }, atSp ? "sp ▶" : (w.off >= 0 ? `+${w.off}` : `${w.off}`)),
        h("td", { class: "mono", onclick: () => w.tags.includes("stack") || w.tags.includes("saved fp") ? jump(w.value) : null,
          style: w.tags.includes("stack") || w.tags.includes("saved fp") ? "cursor:pointer" : "" }, hex(w.value, 16)),
        h("td", { class: "mono" }, w.field || w.tags.join(" ")),
        h("td", {}, w.free ? h("span", { class: "muted" }, w.note ? `stale, below sp: ${w.note}` : "below sp: free (the next push lands here)") : w.note));
      tb.append(tr);
    }
    body.append(h("table", { class: "us-table" },
      h("thead", {}, h("tr", {}, h("th", {}, "address"), h("th", {}, "sp+"), h("th", {}, "value"), h("th", {}, "field / kind"), h("th", {}, "meaning"))),
      tb));
  }

  function jump(addr) {
    const el = body.querySelector(`tr[data-addr="${hex(addr)}"]`);
    if (!el) { toast(`${hex(addr)} is not in the part of the stack shown`, true); return; }
    el.scrollIntoView({ block: "center", behavior: "smooth" });
    el.classList.add("us-flash"); setTimeout(() => el.classList.remove("us-flash"), 1200);
  }

  const visible = () => root.classList.contains("active");
  let lastLive = 0;
  on("tab", (t) => { if (t === "userstack") { pid = defaultPid(); options(); load(); } });
  on("stopped", () => { if (S.state === "stopped" && visible()) { pid = defaultPid(); load(); } else options(); });
  on("cpu-selected", () => { if (visible()) { pid = defaultPid(); load(); } });
  on("snapshot", () => {
    options();
    if (visible() && S.state === "running" && Date.now() - lastLive > 1000) { lastLive = Date.now(); load(); }
  });
  on("state", options);
  on("select-pid", (p) => { pid = p; if (visible()) load(); });
  on("reset", () => { view = null; pid = null; render(); });
  render();
}
