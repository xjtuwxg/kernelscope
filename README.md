# kernelscope (kscope)

[![PyPI](https://img.shields.io/pypi/v/kernelscope)](https://pypi.org/project/kernelscope/)
[![CI](https://github.com/xjtuwxg/kernelscope/actions/workflows/ci.yml/badge.svg)](https://github.com/xjtuwxg/kernelscope/actions/workflows/ci.yml)

**See inside a teaching kernel while it runs.** kernelscope (command: `kscope`) boots xv6 in QEMU and gives
you a browser view of the live kernel: processes, CPUs, page tables, physical memory,
the file system, locks, a system-call timeline, a source-level debugger, and a *crash
doctor* that explains panics, page faults and triple faults.

It supports both common xv6 flavors:

* **xv6-riscv** (MIT 6.1810 / 6.S081 and most xv6 courses)
* **xv6 for x86-64** (the 64-bit port of xv6-public)

```
cd xv6-riscv      # or xv6-public
kscope            # detects the kernel, builds, boots, prints http://localhost:8461/?token=...
```

Students don't need to know gdb to use it. Underneath it is plain gdb + QEMU, so
anything gdb can do still works.

## What you get

| View | What it shows |
|---|---|
| **Overview** | Each CPU (running process or scheduler, interrupt-disable depth); a live process state machine; the process table with the wait channel each sleeping process is blocked on; physical memory usage; every spinlock with its holder (and, on x86, its acquire call stack). Updates **while the kernel runs**. |
| **CPU & Stack** | The CPU's mode (and, while booting, which boot stage it is in). Backtrace with arguments and registers per CPU. Control registers are decoded (`eflags`/`cr0`/`cr3` on x86; `sstatus`/`scause`/`satp` on RISC-V) and changes are highlighted. A gdb expression box (`proc->name` works on x86 too, even though `proc` is a per-CPU variable), plus a breakpoint list. |
| **User Stack** | One process's user stack, word by word, read through its own page table: return addresses (with function names from the user program), saved frame pointers and the call chain, pointers into the stack, and saved copies of `struct trapframe`, found by their contents. That is exactly what signal delivery builds (CS 461 hw5, the MIT alarm lab), so students can check their kernel's work. It also says where the process will resume in user mode, including the x86-64 detail that `sysretq` returns to `%rcx`, not `tf->rip`. |
| **Page Tables** | The page-table tree of any process or a CPU's live root (x86-64 4-level, RISC-V Sv39), with PTE flags. A VA → PA translator showing the bit split and each level of the walk, and the exact level where a walk fails. |
| **Physical Memory** | Every 4 KB frame colored by owner: free, page table, user page, kernel stack, per-CPU, and so on. Frames mapped by more than one PTE are highlighted, which is what dedup and copy-on-write produce. Hover for the owner; click to jump to the mapping. |
| **File System** | The disk (fs.img) as a block map: boot, superblock, log, inodes, bitmap, and used/free data blocks, with hover to see which file owns a block. The directory tree; each inode's block pointers (direct, indirect, and double-indirect for large-file assignments) and contents. A consistency check flags bad block pointers, blocks claimed twice, and bitmap disagreements. Plus the kernel's caches: buffer cache in LRU order, inode cache, log, open-file table with the processes holding each file. |
| **Timeline** | Opt-in tracing of system calls (strace-style, with return values), context switches (per-CPU lanes) and exceptions. |
| **Crash** | On `panic()` the kernel is paused *before* it halts. You get the message, the line that triggered it, an explanation, held locks and the backtrace. Kernel page faults are decoded (CR2 or scause/stval) with a page walk; NULL pointers are called out. User processes killed by a fault are explained the same way, including the C source line from the program's `.asm` listing. Triple faults (x86) show the faulting CPU and instruction. |

Fields students add to `struct proc` (e.g. an alarm counter or trace mask) show up
automatically as extra columns, because all layouts come from the kernel's DWARF
debug info.

### Source view

Open files are tabs; the file list on the left (☰ hides it) groups the tree by role:
boot, kernel, kernel headers, user programs, user library. **Ctrl+click** (⌘+click
on a Mac) a name to jump to its definition (function, struct, macro, global,
assembly label); ← → or Alt+← → go back and forward. The file each CPU is stopped
in is marked ▶ in its tab and in the list. Click a line number to set a breakpoint.

### Following the boot

**Rebuild & reboot** keeps your breakpoints, and **stop at** chooses where the next
boot stops: the very first instruction, the boot loader, the kernel's entry code, or
`main()`. **Power off** stops QEMU; breakpoints set while the machine is off (shown
as ○) are set when it boots again.

From there, Step and Next follow the boot **by source line**, including on x86-64
through 16-bit real mode (`bootasm.S`), 32-bit protected mode (`bootmain.c`), the
switch to long mode (`entry.S`) and on into `main()`. gdb cannot do this by itself
(it treats all of that code as 64-bit), so kscope builds a copy of the boot loader
with debug information, checks that it matches the one in `xv6.img`, and steps boot
code one instruction at a time. The CPU & Stack tab shows the CPU's mode (real,
protected, long; `CR0.PE`, `CR0.PG`, `CR4.PAE`, `EFER.LME/LMA`), and a strip of the
boot stages with an explanation of the current one. On RISC-V the stages are the
boot ROM, `entry.S`, `start()` in machine mode, and `main()` in supervisor mode.

### From the kernel into user code

**→ User** (F7) continues until the process on the selected CPU next returns to
user mode, and stops at its first user instruction: after a system call, after an
interrupt, or in a signal handler the kernel just set up. kscope loads that
program's symbols into gdb, so the source view switches to the user program and
Step and Next work in user code. From the User Stack tab you can do the same for
any process.

### Record and replay

**● Record** saves the session to one `.kscope` file: everything the UI was shown
(console, process snapshots, stops, trace events, crashes) and, at every stop, a copy
of guest RAM and the disk image. Pages are stored once and deduplicated, so a
recording is usually around a megabyte. The browser offers it as a download, so it
also works for remote sessions. To start recording at boot, use `--record`.

```
kscope replay 20261206-195650.kscope
```

opens it in the same UI, with a timeline to move between stops (arrow keys, Page
Up/Down, or Play). Page tables, physical memory, the file system and user stacks are
recomputed from the saved memory. Replay needs only Python and aiohttp: no QEMU, gdb,
compiler or kernel tree. A student can send a recording of a crash to a TA, and an
instructor can keep a lecture demo. Expressions cannot be evaluated in a replay,
since there is no live debugger.

## Install

### Option 1: pipx or uv (Linux, WSL2, macOS)

Requires make, Python 3.9+, and what your course already uses to build xv6:

* xv6-riscv: `qemu-system-riscv64`, a RISC-V cross compiler, and `gdb-multiarch`
  (or `riscv64-unknown-elf-gdb`)
* xv6 x86-64: `qemu-system-x86_64`, gdb with Python (or `gdb-multiarch`, or
  `x86_64-elf-gdb` from Homebrew), and an x86-64 cross compiler where the Makefile
  expects one

```
pipx install kernelscope          # or: uv tool install kernelscope
cd xv6-public && kscope           # "kernelscope" works too
```

The package is called `kernelscope` (the name `kscope` on PyPI belongs to another
project); it installs two equivalent commands, `kscope` and `kernelscope`. To try the
latest development version: `pipx install git+https://github.com/xjtuwxg/kernelscope`.

### Option 2: Docker (any OS, including Apple Silicon)

Everything (QEMU, both cross toolchains, gdb, kscope) is in the image:

```
cd xv6-public
docker run --rm -it -p 127.0.0.1:8461:8461 -v "$PWD":/xv6 --user "$(id -u):$(id -g)" \
    ghcr.io/xjtuwxg/kernelscope
# open the http://localhost:8461/?token=... link it prints
```

(Or build it yourself from this repository: `docker build -t kernelscope .`)

### On a remote machine (SSH or Tailscale)

Run kscope where xv6 lives (a lab server, for example) and use the browser on your own
computer. Two ways:

**SSH tunnel** (works everywhere). kscope notices it is running over SSH and prints
the exact command, e.g.:

```
# on your laptop
ssh -N -L 8461:localhost:8461 you@lab-server
# then open the http://localhost:8461/?token=... link kscope printed
```

**Tailscale** (no tunnel). If both machines are on your tailnet:

```
kscope --tailscale     # prints http://lab-server.<tailnet>.ts.net:8461/?token=...
```

kscope then listens on the Tailscale address as well as localhost, so any of your
devices (laptop, tablet) can open the link.

### Options

```
kscope [DIR]                 kernel source directory (default: .); the kernel is detected
  --lens NAME|FILE           apply an assignment lens (see below)
  --cpus N                   number of CPUs (default: the Makefile's)
  --stop-at WHERE             stop the boot at: first, loader (x86), entry, start (RISC-V), main
  --no-build                 skip `make`
  --port N / --host ADDR     web UI address (default 127.0.0.1:8461)
  --tailscale                also listen on this machine's Tailscale address
  --token T                  fixed access token (default: random; or KSCOPE_TOKEN)
  --gdb PATH                 which gdb to use
  --record [FILE]            record from boot (default: .kscope/recordings/<time>.kscope)

kscope replay FILE.kscope    open a recording (no QEMU or gdb needed)
```

Keyboard: F5 continue, F6 pause, F7 run to user mode, F10 next, F11 step, Shift+F11
finish. Click a line number to toggle a breakpoint; Ctrl/⌘+click a name to go to its
definition, Alt+← / Alt+→ to go back and forward. Click the console to type into the
xv6 shell. In a replay: ← → move between moments, Page Up/Down between stops.

## How it works

```
 browser ⇄ WebSocket ⇄ kscope server ⇄ gdb (MI) ⇄ QEMU gdbstub        run control, registers, stacks
                           │
                           └─ mmap(guest RAM file) ⇄ QEMU memory-backend-file   kernel data structures
```

* **QEMU** runs the course Makefile's own QEMU options (read via `make`), plus a
  gdbstub and `-object memory-backend-file,share=on` so guest RAM is a file.
* **gdb** (started with `-nx`, so personal `.gdbinit`s such as pwndbg or gef don't
  interfere) handles breakpoints, stepping, registers and backtraces through GDB/MI.
  A small helper inside gdb exports struct layouts from DWARF and implements tracing
  (breakpoints that record an event and continue).
* **The server** reads kernel data structures straight out of the mmapped RAM using
  those layouts. This costs nothing to the guest and works while it runs, which is
  how the Overview stays live. Every pointer is bounds-checked, because student
  kernels are often corrupted.
* **OS profiles** (`kernelscope/profiles/`) hold all kernel-specific knowledge: where
  the process table is, how to find each CPU's current process, how to read page
  tables, what a panic message means. The two xv6 profiles share a base class and
  a file-system decoder, and page-table formats are pluggable (`pagetables.py`).
  The web UI only knows general ideas (CPU, process, address space, frame, block),
  so adding a kernel means adding a profile.
* **The file system** is read from fs.img directly (QEMU writes through to it) and
  from the kernel's caches in RAM.
* **User stacks** are read through the process's page table. **→ User** sets a
  breakpoint on the kernel's return-to-user instructions (`iretq`/`sysretq`, or `sret`
  in the trampoline page), conditional on that process's page table being loaded
  (`cr3`/`satp`), then steps once more into user code.
* **Recordings** are zip files: the messages sent to the UI, plus RAM pages and disk
  blocks saved by content hash at each stop. Free xv6 pages (junk bytes plus a
  free-list pointer) are stored as a few bytes each. A replay runs the same profile
  code on the saved memory.

## Security

The kscope page controls a debugger attached to your kernel, so treat its link like a
password:

* Every request needs the random **access token** in the printed link. The first
  visit stores it in a `SameSite=Strict`, HttpOnly cookie and removes it from the
  address bar. This matters on shared lab machines, where other users could
  otherwise connect to your port on `localhost`.
* WebSocket connections from other web sites are refused (Origin check). A page in
  your browser cannot drive kscope.
* User input never reaches gdb as a raw command: line breaks are rejected, breakpoint
  locations are quoted, and gdb's `$_shell()` is blocked in expressions.
* The default bind address is `127.0.0.1`. Use `--tailscale` or an SSH tunnel to
  reach it from elsewhere, rather than `--host 0.0.0.0`.

## Lenses: per-assignment presets

A *lens* is a small TOML (Python 3.11+) or JSON file that course staff ship with an
assignment, usually in `.kscope/lenses/` on the assignment branch. Students pick it
from the **Lens** menu, or start with `kscope --lens hw3`. A lens can:

* show a short guide and a checklist (ticked items are remembered in the browser),
* choose which tabs are visible and which one opens first,
* turn off views that would hand out the answer (for example the page-table tree
  while students write `vmprint`, or syscall tracing while they write `trace`),
* turn on tracing, set breakpoints, and show *watch* expressions at every stop,
* add panic explanations for the mistakes this assignment invites.

```toml
title = "HW3: copy-on-write"
description = "Shared frames show up pink in Physical Memory."
tabs = ["overview", "cpu", "pagetable", "physmem", "timeline", "crash"]
default_tab = "physmem"
disable = ["pagetable.tree"]     # pagetable.tree, pagetable.translate, physmem.owners,
                                 # timeline.syscalls|switches|traps, fs.contents, cpu.eval
trace = ["traps"]
breakpoints = ["sys_dedup"]      # best for functions that run on demand
watch = ["kmem.freelist", "proc->name"]
checklist = ["Fork, then find the shared frames", "Write: a page fault appears in the Timeline"]

[[hints]]
match = "^remap$"
text = "Update the existing PTE instead of calling mappages() again."
```

Tabs are `overview`, `cpu`, `userstack`, `pagetable`, `physmem`, `fs`, `timeline` and
`crash`. `examples/lenses/` has complete examples for UIC CS 461 (xv6 x86-64, hw1–hw7)
and MIT 6.1810 labs (xv6-riscv). `disable` is a nudge, not a lock: students run kscope
on their own machines.

## For instructors

* Lenses (above) are the main way to adapt kscope to an assignment.
* Built-in panic explanations are a plain list of regex → text in each profile
  (`PANIC_HINTS` in `kernelscope/profiles/xv6_*.py`). Add the mistakes you see every
  semester, or put assignment-specific ones in a lens.
* Nothing is changed in the kernel and no instrumentation is needed, so kscope
  works on any student branch.
* It runs locally and sends nothing anywhere. Recordings stay on disk until someone
  shares the file; they contain the kernel sources and the guest's memory.
* Ask students to attach a recording when they report a crash: you can open it with
  `kscope replay` without their code or toolchain.

## Development

```
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -t .                       # unit tests
KSCOPE_XV6=../xv6-public KSCOPE_XV6_RISCV=../xv6-riscv \
  .venv/bin/python -m unittest tests.test_xv6_boot                         # boots both kernels
```

The web UI is plain ES modules in `kernelscope/web/` with no build step.

To release: bump `__version__` in `kernelscope/__init__.py`, commit, and push a tag
`vX.Y.Z`. GitHub Actions then runs the tests and publishes the package to PyPI and
the Docker image to `ghcr.io/xjtuwxg/kernelscope`.

## Roadmap

* **Done:** the file system view, the xv6-riscv profile, lenses, the user-stack view,
  stepping from the kernel into user code, record/replay, and following the boot
  sequence by source line.
* **Phase 3:** a Linux profile (task tree, VMAs, slab, runqueues, modules; built on
  `scripts/gdb` and drgn).

## License

MIT
