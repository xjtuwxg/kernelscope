// CPU & Stack: backtrace with arguments, registers (decoded by the OS profile), lens watches,
// a gdb expression box, and the breakpoint list.
import { S, on, call, h, goToSource, featureOff } from "../core.js";

// The CPU's operating mode and, while it boots, where it is in the boot sequence.
export function bootCard(t) {
  const card = h("div", { class: "card mode-card" });
  const m = t.mode;
  if (m) {
    card.append(h("div", { class: "row" }, h("b", {}, `CPU ${t.cpu}: ${m.name}`),
      h("span", { class: "muted" }, `${m.bits}-bit · paging ${m.paging ? "on" : "off"}`)));
    card.append(h("div", { class: "muted", style: "font-size:12px" }, m.text));
    card.append(h("div", { class: "flagrow" }, (m.flags || []).map((f) =>
      h("span", { class: `mode-flag${f.on ? " on" : ""}`, title: `${f.what}: ${f.on ? "on" : "off"}` }, f.name))));
  }
  const b = t.boot;
  if (b) {
    const i = b.stages.findIndex((s) => s.id === b.current);
    card.append(h("div", { class: "boot-strip" }, b.stages.map((s, k) =>
      h("span", { class: `boot-st${k < i ? " done" : ""}${k === i ? " now" : ""}${s.file ? " file" : ""}`,
                  title: s.file ? `${s.text}\n\nClick to open ${s.file}` : s.text,
                  onclick: () => s.file && goToSource(s.file, null) }, s.title))));
    const cur = b.stages[i];
    if (cur) card.append(h("div", { class: "boot-now" }, h("b", {}, `Boot step ${i + 1} of ${b.stages.length}: ${cur.title}. `), cur.text,
      b.note ? h("div", { class: "muted", style: "margin-top:4px" }, b.note) : null));
  }
  return card;
}

export function initCpu(root) {
  const out = [];
  function render() {
    root.innerHTML = "";
    if (S.state !== "stopped" || !S.stop?.threads?.length) {
      root.append(h("div", { class: "empty" }, S.state === "running" ? "Pause the kernel (F6) or hit a breakpoint to inspect registers and stacks." : "Not stopped."));
      root.append(extras());
      return;
    }
    const t = S.stop.threads.find((t) => t.cpu === S.selectedCpu) || S.stop.threads[0];
    const prev = S.prevRegs[t.cpu] || {};
    if (S.stop.watch?.length) {
      root.append(h("h3", {}, `Watch (from the '${S.lens?.title || "lens"}' lens, CPU ${S.stop.thread - 1})`));
      const box = h("div", { class: "card mono", style: "font-size:12px" });
      for (const w of S.stop.watch) box.append(h("div", {}, h("b", {}, w.expr), " = ", w.error ? h("span", { class: "result-bad" }, w.error) : w.value));
      root.append(box);
    }
    if (t.mode || t.boot) root.append(bootCard(t));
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
    const notes = t.reg_notes || {};
    for (const [k, v] of Object.entries(t.regs || {})) {
      regs.append(h("div", { title: notes[k] || "" }, h("span", {}, k), h("span", { class: prev[k] && prev[k] !== v ? "changed" : "" }, v),
        notes[k] ? h("div", { class: "muted", style: "font-size:11px; padding-left:64px" }, notes[k]) : null));
    }
    root.append(regs);
    root.append(extras());
  }

  function extras() {
    const box = h("div", {});
    if (featureOff("cpu.eval")) {
      box.append(h("h3", {}, "Evaluate"), h("div", { class: "muted" }, "The expression box is turned off by the current lens."));
    } else {
      const res = h("div", { class: "repl-out card" }, out.length ? out.join("\n") : h("span", { class: "muted" },
        S.profile?.name?.includes("riscv") ? "e.g.  myproc()->name   proc[1]   *cpus[0].proc   kmem.freelist" : "e.g.  proc->name   ptable.proc[1]   *proc->tf   cpus[0]   kmem.freelist"));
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
      setTimeout(() => { res.scrollTop = res.scrollHeight; });
    }
    box.append(h("h3", {}, `Breakpoints (${S.breakpoints.length})`));
    if (!S.breakpoints.length) box.append(h("div", { class: "muted" }, "Click a line number in the source view, or type a function name in \"break at\"."));
    for (const b of S.breakpoints) {
      box.append(h("div", { class: "row mono", style: "font-size:12px" },
        h("a", { href: "#", onclick: (e) => { e.preventDefault(); goToSource(b.file, b.line); } }, `#${b.number} ${b.func ? b.func + "() " : ""}${b.file}:${b.line}`),
        b.lens ? h("span", { class: "muted" }, "(from lens)") : null,
        h("button", { class: "small", onclick: () => call("unbreak", { number: b.number }) }, "delete")));
    }
    return box;
  }
  on("stopped", render); on("cpu-selected", render); on("state", render); on("breakpoints", render); on("lens", render);
  render();
}
