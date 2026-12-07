// Page Tables: 4-level x86-64 tree for any process, plus a step-by-step VA -> PA translator.
import { S, on, call, h, hex, flags, toast, featureOff } from "../core.js";

const shifts = () => S.profile?.pt_shifts || [39, 30, 21, 12];
const userTop = () => 1n << BigInt((S.profile?.va_bits || 48) - 1);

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
    const reg = S.profile?.name?.includes("riscv") ? "satp" : "CR3";
    for (const t of S.stop?.threads || []) {
      if (t.pt_root != null) opts.push([JSON.stringify({ root: t.pt_root }), `CPU ${t.cpu}: live ${reg} (${t.reg_notes?.[reg.toLowerCase()] || hex(t.pt_root)})`]);
    }
    const cur = sel.value;
    sel.innerHTML = "";
    for (const [v, l] of opts) sel.append(h("option", { value: v }, l));
    if (opts.some(([v]) => v === cur)) sel.value = cur;
    else if (source && opts.some(([v]) => v === JSON.stringify(source))) sel.value = JSON.stringify(source);
    else if (opts.length) { sel.value = opts[0][0]; if (!source) { source = JSON.parse(opts[0][0]); load(); } }
  }

  const rootArgs = () => source.pid != null ? { pid: source.pid } : { cr3: Number(BigInt(source.root)) };

  async function load() {
    if (!source) return;
    try {
      if (featureOff("pagetable.tree")) { tree = null; error = null; renderTree(); if (vaText) translate(vaText, true); return; }
      tree = await call("pagetable", rootArgs()); error = null;
    } catch (e) { tree = null; error = e.message; }
    renderTree();
    if (vaText) translate(vaText, true);
  }

  function vaRange(node, lvl) {
    const lo = BigInt(node.va);
    const hi = lo + (1n << BigInt(shifts()[lvl])) - 1n;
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
    if (featureOff("pagetable.tree")) { treeBox.append(h("div", { class: "hint" }, `The page-table tree is turned off by the '${S.lens.title}' lens. You can still translate single addresses.`)); return; }
    if (error) { treeBox.append(h("div", { class: "result-bad" }, error)); return; }
    if (!tree) { treeBox.append(h("div", { class: "empty" }, "Select an address space.")); return; }
    const userLeaves = [];
    const last = tree.levels.length - 1;
    const collect = (n, lvl) => { if (n.leaf) { if (lvl === last && BigInt(n.va) < userTop() && /\bU\b/.test(n.flags)) userLeaves.push(n); } else (n.children || []).forEach((c) => collect(c, lvl + 1)); };
    tree.entries.forEach((e) => collect(e, 0));
    treeBox.append(h("div", { class: "muted", style: "margin-bottom:6px" },
      `${tree.format} · root = ${hex(tree.root)} · ${userLeaves.length} user pages mapped · ${tree.leaves} leaf mappings in total`));
    for (const e of tree.entries) treeBox.append(renderNode(e, 0));
  }

  function bitsDiagram(va) {
    const v = BigInt(va);
    const sh = shifts(), lv = S.profile?.pt_levels || ["PML4", "PDPT", "PD", "PT"], vb = S.profile?.va_bits || 48;
    const part = (shift, bits) => (v >> BigInt(shift)) & ((1n << BigInt(bits)) - 1n);
    const cells = [["sign", (v >> BigInt(vb)).toString(16), "vb-s", `bits 63–${vb}`]];
    sh.forEach((s, i) => cells.push([lv[i], part(s, 9), `vb-${i}`, `${s + 8}–${s}`]));
    cells.push(["offset", "0x" + part(0, 12).toString(16), "vb-4", "11–0"]);
    return h("div", { class: "va-bits" }, cells.map(([n, val, cls, bits]) =>
      h("div", { class: cls, style: n === "sign" ? "flex:0.8" : "flex:1" }, h("small", {}, `${n} · ${bits}`), String(val))));
  }

  async function translate(text, quiet = false) {
    text = (text || "").trim();
    if (!text || !source) return;
    vaText = text;
    if (featureOff("pagetable.translate")) { walkBox.innerHTML = ""; walkBox.append(h("div", { class: "hint" }, `The translator is turned off by the '${S.lens.title}' lens.`)); return; }
    let va;
    try { va = BigInt(text.startsWith("0x") ? text : "0x" + text); } catch { toast("not a hex address", true); return; }
    try {
      walk = await call("translate", { ...rootArgs(), va: hex(va) });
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
  on("lens", () => { if (source) load(); });
  on("reset", () => { source = null; tree = null; walk = null; renderTree(); renderWalk(); });
  renderTree();
}
