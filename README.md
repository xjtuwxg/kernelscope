# kscope

**See inside a teaching kernel while it runs.** kscope boots xv6 in QEMU and gives
you a browser view of the live kernel: processes, CPUs, page tables, physical memory,
locks, a system-call timeline, a source-level debugger, and a *crash doctor* that
explains panics, page faults and triple faults.

```
cd xv6-public
kscope            # builds, boots, prints http://localhost:8461/?token=...
```

Students don't need to know gdb to use it. Underneath it is plain gdb + QEMU, so
anything gdb can do still works.

## What you get

| View | What it shows |
|---|---|
| **Overview** | Each CPU (running process or scheduler, `ncli`, interrupts on/off); a live process state machine; the process table with the wait channel each sleeping process is blocked on; physical memory usage; every spinlock with its holder and acquire call stack. Updates **while the kernel runs**. |
| **CPU & Stack** | Backtrace with arguments and registers per CPU, with decoded `eflags`/`cr0`/`cs`/`cr3` and changes highlighted. A gdb expression box, plus a breakpoint list. |
| **Page Tables** | The 4-level x86-64 tree of any process (or a CPU's live CR3), with PTE flags. A VA → PA translator showing the bit split and each level of the walk, and the exact level where a walk fails. |
| **Physical Memory** | Every 4 KB frame colored by owner: free, page table, user page, kernel stack, per-CPU, and so on. Frames mapped by more than one PTE are highlighted, which is what dedup and copy-on-write produce. Hover for the owner; click to jump to the mapping. |
| **Timeline** | Opt-in tracing of system calls (strace-style, with return values), context switches (per-CPU lanes) and exceptions. |
| **Crash** | On `panic()` the kernel is paused *before* it halts. You get the message, the line that triggered it, an explanation, held locks and the backtrace. Kernel page faults get CR2 decoding and a page walk; NULL pointers are called out. User processes killed by a fault are explained the same way. Triple faults show the faulting CPU and instruction. |

Fields students add to `struct proc` (e.g. an alarm counter or trace mask) show up
automatically as extra columns, because all layouts come from the kernel's DWARF
debug info.

## Install

### Option 1: pip / pipx (Linux, WSL2, macOS)

Requires QEMU (`qemu-system-x86_64`), gdb with Python (or `gdb-multiarch`, or
`x86_64-elf-gdb` from Homebrew), make, and an x86-64 cross compiler where your xv6
Makefile expects one.

```
pipx install git+https://github.com/<org>/kscope      # or: pip install .
cd xv6-public && kscope
```

### Option 2: Docker (any OS, including Apple Silicon)

Everything (QEMU, toolchain, gdb, kscope) is in the image:

```
docker build -t kscope .
cd xv6-public
docker run --rm -it -p 127.0.0.1:8461:8461 -v "$PWD":/xv6 --user "$(id -u):$(id -g)" kscope
# open the http://localhost:8461/?token=... link it prints
```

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
kscope [DIR]                 xv6 source directory (default: .)
  --cpus N                   number of CPUs (default: the Makefile's)
  --stop-at-main             stop at the kernel's main()
  --no-build                 skip `make`
  --port N / --host ADDR     web UI address (default 127.0.0.1:8461)
  --tailscale                also listen on this machine's Tailscale address
  --token T                  fixed access token (default: random; or KSCOPE_TOKEN)
  --gdb PATH                 which gdb to use
```

Keyboard: F5 continue, F6 pause, F10 next, F11 step, Shift+F11 finish. Click a line
number to toggle a breakpoint; click the console to type into the xv6 shell.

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
* **OS profiles** (`kscope/profiles/`) hold all kernel-specific knowledge: where
  the process table is, how to find each CPU's current process, how to read page
  tables, what a panic message means. The web UI only knows general ideas
  (CPU, process, address space, frame), so adding a kernel means adding a profile.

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

## For instructors

* Panic explanations are a plain list of regex → text in
  `kscope/profiles/xv6_x86_64.py` (`PANIC_HINTS`). Add the mistakes you see every
  semester.
* Nothing is changed in the kernel and no instrumentation is needed, so kscope
  works on any student branch.
* It runs locally and sends nothing anywhere.

## Development

```
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/python -m unittest discover -s tests -t .                       # unit tests
KSCOPE_XV6=../xv6-public .venv/bin/python -m unittest tests.test_xv6_boot  # boots xv6
```

The web UI is plain ES modules in `kscope/web/` with no build step.

## Roadmap

* **Phase 2:** file system views (on-disk layout, inodes and indirect blocks, buffer
  cache, log); a signal-delivery view of the user stack; per-assignment *lenses*
  (preset views and breakpoints per homework); user-program symbols; record and
  replay of sessions; an `xv6-riscv` profile (MIT 6.1810 and most other courses).
* **Phase 3:** a Linux profile (task tree, VMAs, slab, runqueues, modules; built on
  `scripts/gdb` and drgn).
* **AI tutor (opt-in):** explanations grounded in the live kernel state kscope
  already extracts, built around predict-then-observe exercises rather than
  generating code.

## License

MIT
