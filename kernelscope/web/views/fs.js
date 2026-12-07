// File System: the disk (fs.img) and the kernel's caches (buffer cache, inode cache, log, open files).
import { S, on, call, h, toast, tooltip, featureOff } from "../core.js";

const COLORS = {
  "boot": "#4b5563", "super": "#a78bfa", "log": "#e3a72f", "inodes": "#5aa9ff", "bitmap": "#22d3ee",
  "data (used)": "#3fb950", "data (free)": "#2a3646", "indirect": "#ff9f43", "problem": "#f2555a",
};

export function initFs(root) {
  let disk = null, mem = null, sel = null, visible = false, busy = false, bytes = null, timer = null;
  const diskBox = h("div"), memBox = h("div"), detailBox = h("div", { id: "fs-detail" });
  const canvas = h("canvas", { id: "fs-canvas" });
  root.append(
    h("div", { class: "row" }, h("b", {}, "File system"),
      h("button", { class: "small", onclick: () => load(true) }, "↻ refresh"),
      h("span", { class: "muted" }, "Disk = fs.img right now. The kernel's buffer cache may hold newer blocks that are not written back yet.")),
    diskBox, detailBox, memBox);

  async function load(force = false) {
    if (busy) return;
    busy = true;
    try {
      const [d, m] = await Promise.all([force || !disk ? call("fs_disk") : Promise.resolve(disk), call("fs_memory")]);
      disk = d; mem = m;
      bytes = Uint8Array.from(atob(disk.map), (c) => c.charCodeAt(0));
      renderDisk(); renderMem();
      if (sel != null && force) openInode(sel, true);
    } catch (e) { diskBox.innerHTML = ""; diskBox.append(h("div", { class: "hint" }, e.message)); }
    finally { busy = false; }
  }

  const pathOf = (inum) => disk?.inodes.find((i) => i.inum === inum)?.path || `inode ${inum}`;

  function renderDisk() {
    diskBox.innerHTML = "";
    const g = disk.geometry, sb = disk.sb;
    diskBox.append(h("h3", {}, `On disk: ${sb.size} blocks × ${g.bsize} B`));
    // layout bar
    const bar = h("div", { class: "fs-bar" });
    for (const r of g.regions) {
      const n = r.end - r.start;
      bar.append(h("div", { style: `flex: ${Math.max(1, Math.sqrt(n))}; background: ${COLORS[r.name === "data" ? "data (used)" : r.name]}`,
        title: `${r.name}: blocks ${r.start}–${r.end - 1}` },
        h("b", {}, r.name), h("small", {}, n === 1 ? `#${r.start}` : `${r.start}–${r.end - 1}`)));
    }
    diskBox.append(bar);
    diskBox.append(h("div", { class: "muted", style: "font-size:12px; margin:4px 0 8px" },
      `superblock: ${sb.ninodes} inodes (${g.ipb} per block), ${sb.nlog} log blocks, ${sb.nblocks} data blocks · `
      + `an inode has ${g.ndirect} direct pointers${g.naddrs > g.ndirect ? " + 1 indirect" : ""}${g.naddrs > g.ndirect + 1 ? " + 1 double-indirect" : ""}`
      + (sb.magic != null ? ` · magic 0x${sb.magic.toString(16)}` : "")));
    // block map
    const legend = h("div", { class: "legend" });
    const counts = {};
    for (const b of bytes) counts[disk.kinds[b]] = (counts[disk.kinds[b]] || 0) + 1;
    for (const k of disk.kinds) if (counts[k]) legend.append(h("span", {}, h("span", { class: "sw", style: `background:${COLORS[k]}` }), `${k} `, h("span", { class: "muted" }, counts[k])));
    diskBox.append(legend);
    drawMap();
    diskBox.append(canvas);
    if (disk.problems.length) {
      diskBox.append(h("h3", {}, `Consistency problems (${disk.problems.length})`));
      for (const p of disk.problems) diskBox.append(h("div", { class: "result-bad mono", style: "font-size:12px" }, "✗ " + p));
    }
    // tree + inode table
    diskBox.append(h("h3", {}, `Files (${disk.inodes.length} inodes in use)`));
    const tbl = h("table", {}, h("tr", {}, ["Path", "Inode", "Type", "Size", "Blocks", "Links"].map((c) => h("th", {}, c))));
    const rows = [];
    const visit = (n, depth) => {
      const ino = disk.inodes.find((i) => i.inum === n.inum);
      rows.push({ n, ino, depth });
      for (const c of n.children || []) visit(c, depth + 1);
    };
    visit(disk.tree, 0);
    const listed = new Set(rows.map((r) => r.n.inum));
    for (const ino of disk.inodes) if (!listed.has(ino.inum)) rows.push({ n: { name: "(not in any directory)", inum: ino.inum }, ino, depth: 0, orphan: true });
    for (const { n, ino, depth, orphan } of rows) {
      tbl.append(h("tr", { class: "click" + (sel === n.inum ? " sel" : ""), onclick: () => openInode(n.inum) },
        h("td", { class: "mono", style: `padding-left:${8 + depth * 16}px` }, orphan ? h("span", { class: "result-bad" }, n.name) : (n.type === "dir" && n.inum !== 1 ? n.name + "/" : n.name)),
        h("td", {}, n.inum), h("td", {}, ino?.type ?? "?"), h("td", { class: "mono" }, ino ? ino.size : ""),
        h("td", {}, ino?.nblocks ?? ""), h("td", {}, ino?.nlink ?? "")));
    }
    diskBox.append(tbl);
  }

  function drawMap() {
    const cols = Math.max(32, Math.floor((root.clientWidth - 40) / 9));
    const cell = 9, n = bytes.length, rows = Math.ceil(n / cols);
    canvas.width = cols * cell; canvas.height = rows * cell;
    canvas._cols = cols; canvas._cell = cell;
    const ctx = canvas.getContext("2d");
    for (let b = 0; b < n; b++) {
      const kind = disk.kinds[bytes[b]];
      const own = disk.owners[b];
      ctx.globalAlpha = sel != null && !(own || []).some((o) => o[0] === sel) && !(kind === "inodes" && inodeBlock(sel) === b) ? 0.35 : 1;
      ctx.fillStyle = COLORS[kind];
      ctx.fillRect((b % cols) * cell, Math.floor(b / cols) * cell, cell - 1, cell - 1);
    }
    ctx.globalAlpha = 1;
  }
  const inodeBlock = (inum) => inum == null ? -1 : disk.sb.inodestart + Math.floor(inum / disk.geometry.ipb);
  const blockAt = (e) => {
    const r = canvas.getBoundingClientRect(), sc = canvas.width / r.width;
    const x = Math.floor((e.clientX - r.left) * sc / canvas._cell), y = Math.floor((e.clientY - r.top) * sc / canvas._cell);
    const b = y * canvas._cols + x;
    return x < canvas._cols && b < bytes.length ? b : null;
  };
  canvas.addEventListener("mousemove", (e) => {
    const b = blockAt(e);
    if (b == null) return tooltip(e, null);
    const kind = disk.kinds[bytes[b]];
    const own = (disk.owners[b] || []).map(([i, w, p]) => `${w} of ${p || "inode " + i} (inode ${i})`);
    const inodes = kind === "inodes" ? `inodes ${(b - disk.sb.inodestart) * disk.geometry.ipb}–${(b - disk.sb.inodestart + 1) * disk.geometry.ipb - 1}` : "";
    tooltip(e, `block ${b}  (byte ${b * disk.geometry.bsize})\n${kind}${inodes ? "\n" + inodes : ""}${own.length ? "\n" + own.join("\n") : ""}`);
  });
  canvas.addEventListener("mouseleave", (e) => tooltip(e, null));
  canvas.addEventListener("click", (e) => { const b = blockAt(e); const own = b != null && disk.owners[b]; if (own) openInode(own[0][0]); });

  async function openInode(inum, quiet = false) {
    sel = inum;
    if (disk) { drawMap(); renderDisk(); }
    detailBox.innerHTML = "";
    if (featureOff("fs.contents")) {
      detailBox.append(h("div", { class: "hint" }, "Block lists and file contents are turned off by the current lens."));
      return;
    }
    let d;
    try { d = await call("fs_inode", { inum }); } catch (e) { if (!quiet) toast(e.message, true); return; }
    const di = d.dinode, bl = d.blocks;
    const card = h("div", { class: "card", style: "margin: 10px 0" });
    card.append(h("div", { class: "row" }, h("b", {}, `inode ${inum}: ${pathOf(inum)}`), h("span", { class: "muted" }, `stored in block ${d.block_of_inode}`),
      h("span", { class: "grow" }), h("button", { class: "small", onclick: () => { sel = null; detailBox.innerHTML = ""; renderDisk(); } }, "close")));
    card.append(h("div", { class: "kv mono", style: "margin:6px 0; font-size:12px" },
      ["type", `${di.type} (${d.type})`, "nlink", di.nlink, "size", `${di.size} bytes = ${Math.ceil(di.size / d.bsize)} blocks`,
       "major/minor", `${di.major}/${di.minor}`, "max size", `${d.max_file_blocks} blocks = ${(d.max_file_blocks * d.bsize / 1024).toFixed(0)} KB with this inode layout`]
        .map((x) => h("span", {}, x))));
    // addrs[]
    const grid = h("div", { class: "addrs" });
    di.addrs.forEach((b, i) => {
      const label = i < d.ndirect ? `addrs[${i}]` : i === d.ndirect ? `addrs[${i}] indirect` : `addrs[${i}] double`;
      grid.append(h("div", { class: "addr " + (i < d.ndirect ? "" : "ind") + (b ? "" : " zero") }, h("small", {}, label), b || "0"));
    });
    card.append(h("div", { class: "muted", style: "font-size:12px" }, "Block pointers in the inode:"), grid);
    if (bl.indirect) card.append(blockList(`Indirect block ${bl.indirect.block}: ${bl.indirect.entries.filter(Boolean).length} of ${bl.indirect.entries.length} entries used`, bl.indirect.entries));
    if (bl.double) {
      const box = h("details", { open: true }, h("summary", {}, `Double-indirect block ${bl.double.block}: ${bl.double.children.length} indirect blocks`));
      for (const c of bl.double.children) box.append(blockList(`  [${c.index}] → indirect block ${c.block}: ${c.entries.filter(Boolean).length} entries`, c.entries));
      card.append(box);
    }
    if (bl.bad.length) for (const x of bl.bad) card.append(h("div", { class: "result-bad mono" }, `✗ ${x.where} = ${x.block}: outside the data area`));
    if (di.size) {
      card.append(h("div", { class: "muted", style: "font-size:12px; margin-top:8px" }, `First ${Math.min(di.size, 1024)} bytes${d.binary ? " (binary, shown as hex)" : ""}:`));
      card.append(h("pre", { class: "preview" }, d.binary ? hexdump(d.preview) : d.preview));
    }
    detailBox.append(card);
  }

  function blockList(title, entries) {
    const used = entries.map((b, i) => [i, b]).filter(([, b]) => b);
    return h("div", { style: "margin-top:6px" }, h("div", { class: "muted", style: "font-size:12px" }, title),
      h("div", { class: "mono blocklist" }, used.slice(0, 600).map(([i, b]) => h("span", { title: `entry ${i}` }, b)), used.length > 600 ? " …" : ""));
  }

  function hexdump(s) {
    const out = [];
    for (let i = 0; i < Math.min(s.length, 512); i += 16) {
      const chunk = s.slice(i, i + 16);
      const hx = [...chunk].map((c) => c.charCodeAt(0).toString(16).padStart(2, "0")).join(" ");
      out.push(`${i.toString(16).padStart(4, "0")}  ${hx.padEnd(48)}  ${chunk.replace(/[^\x20-\x7e]/g, ".")}`);
    }
    return out.join("\n");
  }

  function renderMem() {
    memBox.innerHTML = "";
    if (!mem) return;
    memBox.append(h("h3", {}, "In memory: buffer cache ", h("span", { class: "muted", style: "text-transform:none;letter-spacing:0" }, "(most recently used first)")));
    const bt = h("table", {}, h("tr", {}, ["LRU", "Slot", "Block", "Holds", "refcnt", "valid", "dirty", "Locked by"].map((c) => h("th", {}, c))));
    for (const b of mem.bcache || []) {
      if (!b.valid && !b.refcnt) continue;
      bt.append(h("tr", {}, h("td", {}, b.lru ?? "—"), h("td", {}, b.slot), h("td", { class: "mono" }, b.blockno),
        h("td", { class: "mono", style: "font-size:12px" }, b.kind || ""), h("td", {}, b.refcnt),
        h("td", {}, b.valid ? "yes" : ""), h("td", {}, b.dirty ? h("span", { class: "badge st-RUNNABLE" }, "dirty") : ""),
        h("td", {}, b.locked ? `pid ${b.pid}` : "")));
    }
    const unused = (mem.bcache || []).filter((b) => !b.valid && !b.refcnt).length;
    memBox.append(bt, h("div", { class: "muted", style: "font-size:12px" }, `${(mem.bcache || []).length} buffers, ${unused} never used`));
    if (mem.icache) {
      memBox.append(h("h3", {}, `Inode cache (${mem.icache.name}: ${mem.icache.inodes.length} of ${mem.icache.capacity} slots in use)`));
      const it = h("table", {}, h("tr", {}, ["Slot", "Inode", "Path", "ref", "valid", "Type", "Size", "Links", "Locked by"].map((c) => h("th", {}, c))));
      for (const i of mem.icache.inodes) it.append(h("tr", { class: "click", onclick: () => openInode(i.inum) }, h("td", {}, i.slot), h("td", {}, i.inum), h("td", { class: "mono" }, disk ? pathOf(i.inum) : ""),
        h("td", {}, i.ref), h("td", {}, i.valid ? "yes" : ""), h("td", {}, i.type), h("td", {}, i.size), h("td", {}, i.nlink), h("td", {}, i.locked ? `pid ${i.pid}` : "")));
      memBox.append(it);
    }
    if (mem.log) {
      const l = mem.log;
      memBox.append(h("h3", {}, "Log"));
      memBox.append(h("div", { class: "kv mono", style: "font-size:12px" },
        Object.entries(l).filter(([k]) => !k.startsWith("pending")).flatMap(([k, v]) => [h("span", {}, k), h("span", {}, v)]),
        h("span", {}, "pending blocks"), h("span", {}, l.pending.length ? l.pending.map((b, i) => `${b}${l.pending_kinds?.[i] ? ` (${l.pending_kinds[i]})` : ""}`).join(", ") : "none (no transaction waiting to commit)")));
    }
    if (mem.files) {
      memBox.append(h("h3", {}, `Open file table (${mem.files.length} in use)`));
      const ft = h("table", {}, h("tr", {}, ["Slot", "Type", "Inode", "ref", "Mode", "Offset", "Held by"].map((c) => h("th", {}, c))));
      for (const f of mem.files) ft.append(h("tr", {}, h("td", {}, f.slot), h("td", {}, f.type + (f.major != null ? ` (major ${f.major})` : "")),
        h("td", { class: "mono" }, f.inum != null ? `${f.inum} ${disk ? pathOf(f.inum) : ""}` : ""), h("td", {}, f.ref),
        h("td", {}, (f.readable ? "r" : "-") + (f.writable ? "w" : "-")), h("td", {}, f.off), h("td", { class: "mono", style: "font-size:12px" }, f.holders.join(", "))));
      memBox.append(ft);
    }
  }

  on("tab", (t) => { visible = t === "fs"; if (visible) load(true); });
  on("stopped", () => { if (visible) load(true); });
  on("reset", () => { disk = null; mem = null; sel = null; diskBox.innerHTML = ""; memBox.innerHTML = ""; detailBox.innerHTML = ""; });
  clearInterval(timer);
  timer = setInterval(() => { if (visible && S.state === "running") load(false); }, 2000);
}
