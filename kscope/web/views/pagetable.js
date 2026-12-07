// Page Tables: 4-level x86-64 tree for any process, plus a step-by-step VA -> PA translator.
import { S, on, call, h, hex, flags, toast } from "../core.js";

const LEVEL_SPAN = [1n << 39n, 1n << 30n, 1n << 21n, 1n << 12n];

export function initPageTable(root) {
  let source = null; // {pid} or {cr3, label}
  let tree = null, error = null, walk = null, vaText = "";

  const sel = h("select", { onchange: () => { source = JSON.parse(sel.value); load(); } });
  const refresh = h("button", { class: "small", onclick: () => load() }, "↻ refresh");
  const vaInput = h("input", { placeholder: "virtual address, e.g. 0x1000", style: "width: 220px", onkeydown: (e) => { if (e.key === "Enter") translate(vaInput.value); } });
  const treeBox = h("div", { class: "pt-tree" });
  const walkBox = h("div", {});
  const head = h("div", {},
    h("div", { class: "row" }, h("b", {}, "Address space"), sel, refresh, h("span", { class: "grow" })),
    h("h3", {}, "Translate a virtual address"),
    h("div", { class: "row" }, vaInput, h("button", { onclick: () => translate(vaInput.value) }, "walk"),
      h("span", { class: "muted" }, "or click any mapping in the tree")),
    walkBox,
    h("h3", {}, "Page table tree ", h("span", { class: "muted", style: "text-transform:none;letter-spacing:0" }, "(present entries only; kernel half collapsed)")),
    treeBox);
  root.append(head);

  function options() {
    const opts = [];
    for (const p of (S.snapshot?.procs || []).filter((p) => !p.error && p.pgdir).sort((a, b) => a.pid - b.pid)) {
      opts.push([JSON.stringify({ pid: p.pid }), `pid ${p.pid}: ${p.name} (${p.state.toLowerCase()})`]);
    }
    for (const t of S.stop?.threads || []) {
      if (t.regs?.cr3) opts.push([JSON.stringify({ cr3: t.regs.cr3, label: `CPU ${t.cpu} CR3` }), `CPU ${t.cpu}: live CR3 (${t.regs.cr3})`]);
    }
    const cur = sel.value;
    sel.innerHTML = "";
    for (const [v, l] of opts) sel.append(h("option", { value: v }, l));
    if (opts.some(([v]) => v === cur)) sel.value = cur;
    else if (source && opts.some(([v]) => v === JSON.stringify(source))) sel.value = JSON.stringify(source);
    else if (opts.length) { sel.value = opts[0][0]; if (!source) { source = JSON.parse(opts[0][0]); load(); } }
  }

  async function load() {
    if (!source) return;
    try {
      const args = source.pid != null ? { pid: source.pid } : { cr3: Number(BigInt(source.cr3) & 0x000ffffffffff000n) };
      tree = await call("pagetable", args); error = null;
    } catch (e) { tree = null; error = e.message; }
    renderTree();
    if (vaText) translate(vaText, true);
  }

  function vaRange(node, lvl) {
    const lo = BigInt(node.va);
    const hi = lo + LEVEL_SPAN[lvl] - 1n;
    return `${hex(lo)}–${hex(hi)}`;
  }

  function renderNode(node, lvl, parentLabel) {
    const label = `${tree.levels[lvl]}[${node.i}]`;
    const kids = node.children || [];
    const open = lvl === 0 ? node.i < 256 : true;
    const box = h("div", { class: "pt-node" });
    const childBox = h("div", { class: "pt-children", style: open ? "" : "display:none" });
    const tw = h("span", { class: "pt-tw" }, node.leaf ? "·" : open ? "▾" : "▸");
    const row = h("div", { class: "pt-row", title: `entry ${hex(node.e)}`, onclick: () => {
      if (node.leaf) { vaInput.value = hex(node.va); translate(hex(node.va)); return; }
      const shown = childBox.style.display !== "none";
      childBox.style.display = shown ? "none" : ""; tw.textContent = shown ? "▸" : "▾";
    } },
      tw, h("span", { class: "pt-lvl" }, label),
      node.leaf ? h("span", { class: "pt-va" }, `va ${hex(node.va)}${node.size > 4096 ? ` (${node.size >= 1 << 30 ? "1 GB" : "2 MB"} page)` : ""}`) :
        h("span", { class: "muted" }, vaRange(node, lvl)),
      flags(node.flags),
      h("span", {}, node.leaf ? "→ pa " : "→ table at pa ", h("span", { class: "mono" }, hex(node.pa))),
      !node.leaf ? h("span", { class: "muted" }, `${kids.length} present`) : null);
    box.append(row);
    if (!node.leaf) {
      for (const k of kids) childBox.append(k.error ? h("div", { class: "result-bad" }, k.error) : renderNode(k, lvl + 1, label));
      if (node.truncated) childBox.append(h("div", { class: "muted" }, "… (truncated)"));
      box.append(childBox);
    }
    return box;
  }

  function renderTree() {
    treeBox.innerHTML = "";
    if (error) { treeBox.append(h("div", { class: "result-bad" }, error)); return; }
    if (!tree) { treeBox.append(h("div", { class: "empty" }, "Select an address space.")); return; }
    const userLeaves = [];
    const collect = (n, lvl) => { if (n.leaf) { if (lvl === 3 && BigInt(n.va) < 0x800000000000n) userLeaves.push(n); } else (n.children || []).forEach((c) => collect(c, lvl + 1)); };
    tree.entries.forEach((e) => collect(e, 0));
    treeBox.append(h("div", { class: "muted", style: "margin-bottom:6px" },
      `root (CR3) = ${hex(tree.root)} · ${userLeaves.length} user pages mapped · ${tree.leaves} leaf mappings in total`));
    for (const e of tree.entries) treeBox.append(renderNode(e, 0));
  }

  function bitsDiagram(va) {
    const v = BigInt(va);
    const part = (shift, bits) => (v >> BigInt(shift)) & ((1n << BigInt(bits)) - 1n);
    const cells = [
      ["sign", (v >> 48n).toString(16), "vb-s", "bits 63–48"],
      ["PML4", part(39, 9), "vb-0", "47–39"], ["PDPT", part(30, 9), "vb-1", "38–30"],
      ["PD", part(21, 9), "vb-2", "29–21"], ["PT", part(12, 9), "vb-3", "20–12"],
      ["offset", "0x" + part(0, 12).toString(16), "vb-4", "11–0"],
    ];
    return h("div", { class: "va-bits" }, cells.map(([n, val, cls, bits]) =>
      h("div", { class: cls, style: n === "sign" ? "flex:0.8" : "flex:1" }, h("small", {}, `${n} · ${bits}`), String(val))));
  }

  async function translate(text, quiet = false) {
    text = (text || "").trim();
    if (!text || !source) return;
    vaText = text;
    let va;
    try { va = BigInt(text.startsWith("0x") ? text : "0x" + text); } catch { toast("not a hex address", true); return; }
    try {
      const args = source.pid != null ? { pid: source.pid } : { cr3: Number(BigInt(source.cr3) & 0x000ffffffffff000n) };
      walk = await call("translate", { ...args, va: hex(va) });
    } catch (e) { if (!quiet) toast(e.message, true); return; }
    renderWalk();
  }

  function renderWalk() {
    walkBox.innerHTML = "";
    if (!walk) return;
    walkBox.append(bitsDiagram(walk.va));
    const chain = h("div", { class: "walk" });
    walk.steps.forEach((s, i) => {
      if (i) chain.append(h("span", { class: "arrow" }, "→"));
      const present = s.entry != null && (BigInt(s.entry) & 1n) === 1n;
      chain.append(h("div", { class: `card step vb-${i} ${present ? "" : "bad"}` },
        h("div", {}, h("b", {}, `${s.level}[${s.index}]`)),
        h("div", { class: "mono muted", style: "font-size:11px" }, `table @ pa ${hex(s.table)}`),
        h("div", { class: "mono", style: "font-size:11.5px" }, `entry ${s.entry != null ? hex(s.entry) : "?"}`),
        h("div", {}, present ? flags(s.flags) : h("span", { class: "result-bad" }, "not present"))));
    });
    walkBox.append(chain);
    walkBox.append(h("div", { style: "margin-top:8px" }, walk.ok ?
      h("span", {}, h("span", { class: "result-ok" }, `✓ ${hex(walk.va)} → physical ${hex(walk.pa)}`),
        h("span", { class: "muted" }, `  (${walk.page_size >= 1 << 30 ? "1 GB" : walk.page_size >= 1 << 21 ? "2 MB" : "4 KB"} page, ${walk.perms.text})`)) :
      h("span", { class: "result-bad" }, `✗ page fault: ${walk.fault}`)));
  }

  on("snapshot", options);
  on("stopped", () => { options(); if (S.state === "stopped") load(); });
  on("select-pid", (pid) => { source = { pid }; options(); sel.value = JSON.stringify(source); load(); });
  on("translate", ({ pid, va }) => { if (pid != null) { source = { pid }; options(); sel.value = JSON.stringify(source); } vaInput.value = va; load().then(() => translate(va)); });
  on("tab", (t) => { if (t === "pagetable") { options(); if (!tree) load(); } });
  on("reset", () => { source = null; tree = null; walk = null; renderTree(); renderWalk(); });
  renderTree();
}
