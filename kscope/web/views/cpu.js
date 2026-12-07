// CPU & Stack: registers (with decoding), backtrace with arguments, and a gdb expression box.
import { S, on, call, h, hex, goToSource, bigVal } from "../core.js";

const EFLAGS = [[0, "CF"], [2, "PF"], [4, "AF"], [6, "ZF"], [7, "SF"], [8, "TF"], [9, "IF"], [10, "DF"], [11, "OF"]];

function decodeReg(name, v) {
  const n = bigVal(v);
  if (n == null) return "";
  if (name === "eflags") return EFLAGS.filter(([b]) => (n >> BigInt(b)) & 1n).map(([, s]) => s).join(" ");
  if (name === "cr0") return [((n & 1n) ? "PE" : ""), ((n >> 31n) & 1n ? "PG" : ""), ((n >> 16n) & 1n ? "WP" : "")].filter(Boolean).join(" ");
  if (name === "cs") return (n & 3n) === 3n ? "user mode (CPL 3)" : `kernel mode (CPL ${n & 3n})`;
  if (name === "cr3") {
    const pa = n & 0x000ffffffffff000n;
    const p = (S.snapshot?.procs || []).find((p) => p.pgdir && (BigInt(p.pgdir) - 0xffff800000000000n) === pa);
    return p ? `page table of ${p.name} (pid ${p.pid})` : "kernel page table (kpml4)";
  }
  return "";
}

export function initCpu(root) {
  const out = [];
  function render() {
    root.innerHTML = "";
    if (S.state !== "stopped" || !S.stop?.threads?.length) {
      root.append(h("div", { class: "empty" }, S.state === "running" ? "Pause the kernel (F6) or hit a breakpoint to inspect registers and stacks." : "Not stopped."));
      root.append(repl());
      return;
    }
    const t = S.stop.threads.find((t) => t.cpu === S.selectedCpu) || S.stop.threads[0];
    const prev = S.prevRegs[t.cpu] || {};
    root.append(h("h3", {}, `CPU ${t.cpu}: backtrace`));
    const bt = h("div", { class: "bt" });
    for (const f of t.bt || []) {
      const args = (f.args || []).map((a) => `${a.name}=${a.value ?? "…"}`).join(", ");
      bt.append(h("div", { class: "fr", onclick: () => goToSource(f.file, f.line), title: f.addr },
        h("span", { class: "muted" }, `#${f.level} `), h("b", {}, f.func || "??"), `(${args})`,
        f.file ? h("span", { class: "muted" }, `  ${f.file}:${f.line}`) : h("span", { class: "muted" }, `  ${f.addr}`)));
    }
    if (!t.bt?.length) bt.append(h("div", { class: "muted" }, t.error || "no frames"));
    root.append(bt);
    root.append(h("h3", {}, `CPU ${t.cpu}: registers`, h("span", { class: "muted", style: "text-transform:none; letter-spacing:0" }, "   (changed since last stop shown in amber)")));
    const regs = h("div", { class: "regs" });
    for (const [k, v] of Object.entries(t.regs || {})) {
      const dec = decodeReg(k, v);
      regs.append(h("div", { title: dec }, h("span", {}, k), h("span", { class: prev[k] && prev[k] !== v ? "changed" : "" }, v),
        dec ? h("div", { class: "muted", style: "font-size:11px; padding-left:64px" }, dec) : null));
    }
    root.append(regs);
    root.append(repl());
  }
  function repl() {
    const box = h("div", {});
    const res = h("div", { class: "repl-out card" }, out.length ? out.join("\n") : h("span", { class: "muted" }, "e.g.  proc->name   ptable.proc[1]   *proc->tf   cpus[0]   kmem.freelist"));
    const input = h("input", { placeholder: "gdb expression, evaluated in the selected CPU's frame", style: "width:100%", onkeydown: async (e) => {
      if (e.key !== "Enter" || !input.value.trim()) return;
      const expr = input.value.trim();
      try { const v = await call("eval", { expr, thread: S.selectedCpu + 1, frame: 0 }); out.push(`> ${expr}\n${v}`); }
      catch (err) { out.push(`> ${expr}\n! ${err.message}`); }
      if (out.length > 50) out.shift();
      render();
      root.querySelector("input")?.focus();
    } });
    box.append(h("h3", {}, "Evaluate"), input, h("div", { style: "height:6px" }), res);
    box.append(h("h3", {}, `Breakpoints (${S.breakpoints.length})`));
    if (!S.breakpoints.length) box.append(h("div", { class: "muted" }, "Click a line number in the source view, or type a function name in \"break at\"."));
    for (const b of S.breakpoints) {
      box.append(h("div", { class: "row mono", style: "font-size:12px" },
        h("a", { href: "#", onclick: (e) => { e.preventDefault(); goToSource(b.file, b.line); } }, `#${b.number} ${b.func ? b.func + "() " : ""}${b.file}:${b.line}`),
        h("button", { class: "small", onclick: () => call("unbreak", { number: b.number }) }, "delete")));
    }
    setTimeout(() => { res.scrollTop = res.scrollHeight; });
    return box;
  }
  on("stopped", render); on("cpu-selected", render); on("state", render); on("breakpoints", render);
  render();
}
