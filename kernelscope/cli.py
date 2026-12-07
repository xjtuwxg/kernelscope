"""Command line entry point: ``kscope [xv6] [DIR]``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import webbrowser

from . import __version__
from .profiles import PROFILES, detect_profile


def _check_tools(prof_cls, gdb: str | None) -> list[str]:
    missing = []
    qemu = "qemu-system-riscv64" if "riscv" in prof_cls.name else "qemu-system-x86_64"
    if not shutil.which(qemu):
        missing.append(f"{qemu} (install QEMU)")
    if not (gdb or any(shutil.which(c) for c in prof_cls.gdb_candidates)):
        missing.append("a gdb with Python support: " + " or ".join(prof_cls.gdb_candidates))
    if not shutil.which("make"):
        missing.append("make")
    return missing


def _tailscale_info() -> tuple[str | None, str | None]:
    """(IPv4 address, MagicDNS name) of this machine on the tailnet, if any."""
    if not shutil.which("tailscale"):
        return None, None
    try:
        ip = subprocess.run(["tailscale", "ip", "-4"], capture_output=True, text=True, timeout=5).stdout.split()
        st = json.loads(subprocess.run(["tailscale", "status", "--json"], capture_output=True,
                                       text=True, timeout=5).stdout or "{}")
        dns = (st.get("Self") or {}).get("DNSName", "").rstrip(".") or None
        return (ip[0] if ip else None), dns
    except (OSError, ValueError, subprocess.SubprocessError):
        return None, None


def _over_ssh() -> bool:
    return bool(os.environ.get("SSH_CONNECTION") or os.environ.get("SSH_CLIENT"))


def _can_open_browser() -> bool:
    if _over_ssh():
        return False
    if sys.platform.startswith("linux"):
        # on a headless box webbrowser.open() may start a text browser in this terminal
        return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="kscope",
        description="Visualize and debug a teaching kernel (xv6) running in QEMU, in your browser.",
        epilog="To open a recording: kscope replay FILE.kscope (needs no QEMU, gdb or kernel tree).")
    ap.add_argument("target", nargs="?", default=".",
                    help="kernel source directory (default: current directory). "
                         "You may prefix a profile name, e.g. 'kscope xv6 path/'")
    ap.add_argument("dir", nargs="?", help=argparse.SUPPRESS)
    ap.add_argument("--profile", choices=sorted(PROFILES), help="force an OS profile")
    ap.add_argument("--port", type=int, default=None, help="web UI port (default: 8461, or the next free one)")
    ap.add_argument("--host", default="127.0.0.1",
                    help="bind address (default 127.0.0.1; use 0.0.0.0 inside Docker)")
    ap.add_argument("--tailscale", action="store_true",
                    help="also listen on this machine's Tailscale address, so any device on "
                         "your tailnet can open kscope")
    ap.add_argument("--token", default=os.environ.get("KSCOPE_TOKEN"),
                    help="access token (default: random each run; or set KSCOPE_TOKEN)")
    ap.add_argument("--cpus", type=int, help="number of CPUs (default: the Makefile's)")
    ap.add_argument("--no-build", action="store_true", help="do not run make first")
    ap.add_argument("--no-browser", action="store_true", help="do not open a browser")
    ap.add_argument("--stop-at", metavar="WHERE",
                    help="stop the boot at: first (the first instruction), loader (x86 boot loader), "
                         "entry (kernel entry), start (RISC-V start()), or main")
    ap.add_argument("--stop-at-main", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--gdb", help="gdb binary to use (default: depends on the kernel's architecture)")
    ap.add_argument("--lens", help="assignment lens: a name from .kscope/lenses/ or a path to a "
                                   ".toml/.json file")
    ap.add_argument("--record", nargs="?", const="auto", metavar="FILE",
                    help="record the session from boot (default file: .kscope/recordings/<time>.kscope)")
    ap.add_argument("--version", action="version", version=f"kscope {__version__}")
    args = ap.parse_args(argv)

    target, src = args.target, args.dir
    replay_file = None
    if target == "replay":
        if not src:
            print("kscope: usage: kscope replay FILE.kscope", file=sys.stderr)
            return 2
        replay_file = src
    elif target.endswith(".kscope") and src is None and os.path.isfile(target):
        replay_file = target
    if replay_file:
        return _serve_replay(os.path.abspath(replay_file), args)
    profile_name = args.profile
    if src is None:
        if target in PROFILES or target in ("xv6", "xv6-riscv", "riscv"):
            profile_name = profile_name or target
            src = "."
        else:
            src = target
    else:
        profile_name = profile_name or target
    src = os.path.abspath(src)

    if profile_name == "riscv":
        profile_name = "xv6-riscv"
    prof_cls = PROFILES.get(profile_name) if profile_name and profile_name != "xv6" else detect_profile(src)
    if prof_cls is None:
        print(f"kscope: {src} does not look like a supported kernel tree "
              f"(supported: {', '.join(sorted(PROFILES))})", file=sys.stderr)
        return 2

    from .session import Session

    missing = _check_tools(prof_cls, args.gdb)
    if missing:
        print("kscope: missing required tools:\n  - " + "\n  - ".join(missing), file=sys.stderr)
        return 2
    from .lens import LensError, resolve
    profile = prof_cls(src)
    lens = None
    if args.lens:
        try:
            lens = resolve(src, args.lens)
        except LensError as e:
            print(f"kscope: {e}", file=sys.stderr)
            return 2
    record = args.record
    if record and record != "auto":
        record = os.path.abspath(record)
    session = Session(profile, cpus=args.cpus, build=not args.no_build, gdb=args.gdb,
                      stop_at_start=args.stop_at_main, lens=lens, record=record)
    if args.stop_at:
        ids = [b["id"] for b in profile.boot_stops()]
        if args.stop_at not in ids:
            print(f"kscope: --stop-at must be one of: {', '.join(ids)}", file=sys.stderr)
            return 2
        session.boot_stop = args.stop_at
    return _serve(session, args, f"{profile.title} at {src}")


def _serve_replay(path: str, args) -> int:
    from .recorder import RecordingError
    from .replay import ReplaySession
    try:
        session = ReplaySession(path)
    except (RecordingError, OSError) as e:
        print(f"kscope: {e}", file=sys.stderr)
        return 2
    m = session.rec.meta
    return _serve(session, args, f"replaying {os.path.basename(path)} ({m.get('title')}, "
                                 f"{m.get('stops', 0)} stops, recorded {m.get('created')})")


def _serve(session, args, what: str) -> int:
    from aiohttp import web

    from .server import Server
    server = Server(session, token=args.token)
    ts_ip, ts_dns = _tailscale_info() if args.tailscale else (None, None)
    if args.tailscale and not ts_ip:
        print("kscope: --tailscale: no Tailscale address found (is tailscale up?)", file=sys.stderr)
        return 2
    hosts = [args.host] + ([ts_ip] if ts_ip and args.host not in ("0.0.0.0", ts_ip) else [])

    async def run() -> None:
        runner = web.AppRunner(server.app())
        await runner.setup()
        ports = [args.port] if args.port else list(range(8461, 8481))
        for port in ports:
            sites = []
            try:
                for host in hosts:
                    site = web.TCPSite(runner, host, port)
                    await site.start()
                    sites.append(site)
                break
            except OSError:
                for site in sites:
                    await site.stop()
                if port == ports[-1]:
                    print(f"kscope: port {port} is in use (is another kscope running?). "
                          f"Try --port N.", file=sys.stderr)
                    await runner.cleanup()
                    return
        server.port = port
        q = f"?token={server.token}"
        local = f"http://localhost:{port}/{q}"
        print(f"kscope {__version__}: {what}")
        if ts_ip:
            print(f"  open on any device in your tailnet:  http://{ts_dns or ts_ip}:{port}/{q}")
            if ts_dns:
                print(f"                               or:  http://{ts_ip}:{port}/{q}")
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            print(f"  listening on {args.host}:{port}; only the token protects it")
        if _over_ssh():
            host = socket.gethostname()
            print("  You are logged in over SSH. On your own computer, run:")
            print(f"      ssh -N -L {port}:localhost:{port} {getpass.getuser()}@{host}")
            print(f"  and then open {local}")
            if not ts_ip and shutil.which("tailscale"):
                print("  (or restart with --tailscale to skip the tunnel)")
        else:
            print(f"  open {local}")
        print("  Ctrl-C to quit")
        if not args.no_browser and _can_open_browser():
            try:
                webbrowser.open(local)
            except Exception:
                pass
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                pass
        asyncio.create_task(session.start())
        await stop.wait()
        print("\nkscope: shutting down")
        await session.shutdown()
        await runner.cleanup()

    asyncio.run(run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
