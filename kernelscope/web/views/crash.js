// Crash doctor: kernel panics, triple faults, and user-process faults, explained.
import { S, on, emit, h, hex, flags, goToSource } from "../core.js";

function walkView(walk) {
  if (!walk) return null;
  const chain = h("div", { class: "walk", style: "margin-top:6px" });
  walk.steps.forEach((s, i) => {
    if (i) chain.append(h("span", { class: "arrow" }, "→"));
    const present = s.entry != null && (BigInt(s.entry) & 1n) === 1n;
    chain.append(h("div", { class: `card step ${present ? "" : "bad"}` },
      h("b", {}, `${s.level}[${s.index}]`), h("div", {}, present ? flags(s.flags) : h("span", { class: "result-bad" }, "not present"))));
  });
  return h("div", {}, h("div", { class: "muted" }, `Page-table walk for ${hex(walk.va)}:`), chain,
    h("div", { style: "margin-top:4px" }, walk.ok ? h("span", { class: "result-ok" }, `mapped → pa ${hex(walk.pa)} (${walk.perms.text})`) :
      h("span", { class: "result-bad" }, walk.fault)));
}

function trapView(trap) {
  if (!trap) return null;
  const label = trap.scause != null ? `scause ${trap.scause}` : `Trap ${trap.trapno}`;
  return h("div", { class: "card", style: "margin-top:10px" },
    h("div", {}, h("b", {}, `${label}: ${trap.name}`), trap.pc_sym ? h("span", { class: "muted" }, `  at ${trap.pc_sym}`) : null),
    trap.err ? h("div", { class: "mono", style: "margin-top:4px" }, `${trap.err.code != null ? `error code ${trap.err.code}: ` : ""}${trap.err.text}`) : null,
    trap.addr != null ? h("div", { class: "mono" }, `${trap.addr_label || "faulting address"} = ${hex(trap.addr)}`) : null,
    trap.hint ? h("div", { class: "hint" }, trap.hint) : null,
    walkView(trap.walk));
}

export function initCrash(root) {
  function render() {
    root.innerHTML = "";
    const c = S.crash;
    if (c) {
      const card = h("div", { class: "crash" });
      card.append(h("h2", {}, c.title));
      if (c.kind === "panic") {
        if (c.origin) card.append(h("div", {}, "Detected in ", h("a", { href: "#", onclick: (e) => { e.preventDefault(); goToSource(c.origin.file, c.origin.line); } },
          h("b", { class: "mono" }, `${c.origin.func}() ${c.origin.file}:${c.origin.line}`)), ` on CPU ${c.cpu}.`));
        card.append(c.hint ? h("div", { class: "hint" }, c.hint) : h("div", { class: "muted", style: "margin-top:6px" }, "No explanation on file for this panic message yet; read the backtrace from the top: the first frame below panic() is the check that failed."));
        card.append(trapView(c.trap));
        if (c.held_locks?.length) {
          card.append(h("h3", {}, "Locks held at the time"));
          for (const l of c.held_locks) card.append(h("div", { class: "mono", style: "font-size:12px" }, `${l.name} (CPU ${l.cpu ?? "?"})${l.pcs.length ? " acquired at " + l.pcs.map((p) => p.sym).join(" ← ") : ""}`));
        }
        card.append(h("h3", {}, "Backtrace"));
        const bt = h("div", { class: "bt" });
        for (const f of c.bt || []) {
          const args = (f.args || []).map((a) => `${a.name}=${a.value ?? "…"}`).join(", ");
          bt.append(h("div", { class: "fr" + (c.origin && f.level === c.origin.level ? " origin" : ""), onclick: () => goToSource(f.file, f.line) },
            h("span", { class: "muted" }, `#${f.level} `), h("b", {}, f.func || "??"), `(${args})`, f.file ? h("span", { class: "muted" }, `  ${f.file}:${f.line}`) : ""));
        }
        card.append(bt);
        card.append(h("div", { class: "muted", style: "margin-top:8px" }, "The kernel is paused at the start of panic(). Use the CPU & Stack tab to inspect variables in any frame. Continue prints the panic on the console and halts."));
      } else if (c.kind === "triple-fault") {
        const f = (c.cpus || [])[0];
        if (f && f.cpu === c.cpu) card.append(h("div", {}, "CPU ", h("b", {}, c.cpu), " faulted at ",
          h("a", { href: "#", onclick: (e) => { e.preventDefault(); goToSource(f.file, f.line); } }, h("b", { class: "mono" }, `${f.sym || f.rip}${f.file ? ` (${f.file}:${f.line})` : ""}`)), "."));
        card.append(h("div", { class: "hint" }, c.summary));
        for (const x of c.cpus || []) {
          card.append(h("h3", {}, `CPU ${x.cpu}${x.cpu === c.cpu ? " (faulted)" : ""}`));
          card.append(h("div", { class: "kv mono", style: "font-size:12px" }, h("span", {}, "rip"), h("span", {}, `${x.rip} ${x.sym ? "<" + x.sym + ">" : ""}`),
            Object.entries(x.regs || {}).flatMap(([k, v]) => [h("span", {}, k), h("span", {}, v)])));
          if (x.cpu === c.cpu) {
            const bt = h("div", { class: "bt", style: "margin-top:4px" });
            for (const fr of x.bt || []) bt.append(h("div", { class: "fr", onclick: () => goToSource(fr.file, fr.line) },
              h("span", { class: "muted" }, `#${fr.level} `), h("b", {}, fr.func || "??"), fr.file ? h("span", { class: "muted" }, `  ${fr.file}:${fr.line}`) : ""));
            card.append(bt);
          }
        }
        card.append(h("div", { class: "muted", style: "margin-top:8px" }, "The VM is halted at the moment of the fault. Fix the bug, then use ⟲ Rebuild & reboot."));
      }
      root.append(card);
    }
    if (S.userFaults.length) {
      root.append(h("h3", {}, "User-process faults (the kernel killed the process)"));
      for (const f of S.userFaults) {
        root.append(h("div", { class: "card", style: "margin-bottom:8px" },
          h("div", {}, h("b", {}, `pid ${f.pid}${f.name ? ` (${f.name})` : ""}`), f.cpu != null ? ` on CPU ${f.cpu}: ` : ": ", h("b", {}, f.trap?.name || "trap"), ` at user pc ${hex(f.pc)}`),
          f.source ? h("div", { style: "margin-top:6px" }, h("div", { class: "muted", style: "font-size:12px" }, `From ${f.source.file}:`),
            h("pre", { class: "preview" }, [...f.source.source, f.source.insn ? `  → ${f.source.insn}` : "(pc not found in the listing; was the program rebuilt?)"].join("\n"))) : null,
          trapView(f.trap)));
      }
    }
    if (!c && !S.userFaults.length) {
      root.append(h("div", { class: "empty" }, "No crashes. When the kernel panics, triple-faults, or kills a process for a bad memory access, the diagnosis appears here."));
    }
  }
  on("crash", render);
  on("reset", render);
  render();
}
