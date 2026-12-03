#!/usr/bin/env python3
"""ZERO UI workbench for the autonomous recon agent.

    python ui.py --port 8000 --no-browser

Standard library only. The browser drives the project's real `ReconAgent`,
`SimulatedNetwork` and `ToolBelt`; nothing here reimplements the search or the
scope gate. Every run builds a fresh seeded estate, so results are
reproducible and no state leaks between engagements.

There is still no socket to a real host: `SimulatedNetwork` is the only
network this process can reach. Scope is default-deny, and the probe endpoint
surfaces `OutOfScope` as a refusal rather than hiding it.
"""

import argparse
import json
import mimetypes
import sys
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

# Avoid Windows sandbox registry PermissionError inside mimetypes.
mimetypes.MimeTypes.read_windows_registry = lambda self, strict=True: None

_MIME_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml; charset=utf-8",
    ".png": "image/png",
    ".ico": "image/x-icon",
}

import agent as agent_mod
import bench
import network as network_mod
import tools as tools_mod

ROOT = Path(__file__).resolve().parent
UI_DIR = ROOT / "ui"
MAX_BODY = 1 << 20
STRATEGIES = ("agent", "sweep", "random")


def _entries(value, default):
    """Scope entries as a list. Accepts a list or a comma/space string."""
    if value is None:
        value = default
    if isinstance(value, str):
        return [part for part in value.replace(",", " ").split() if part]
    return [str(part).strip() for part in value if str(part).strip()]


def _int(payload, key, default, low, high):
    value = int(float(payload.get(key, default)))
    if not low <= value <= high:
        raise ValueError(f"{key} must be between {low} and {high}")
    return value


def _build(payload):
    seed = _int(payload, "seed", 42, 0, 10_000_000)
    hosts = _int(payload, "hosts", 24, 1, 254)
    budget = _int(payload, "budget", 250, 1, 20_000)
    allow = _entries(payload.get("allow"), ("10.4.",))
    deny = _entries(payload.get("deny"), ())
    scope = network_mod.Scope(allow=tuple(allow), deny=tuple(deny))
    net = network_mod.SimulatedNetwork(seed=seed, hosts=hosts)
    belt = tools_mod.ToolBelt(net, scope=scope, budget=budget)
    return seed, hosts, budget, scope, net, belt


def _admit(belt, targets):
    """Filter targets up front, recording refusals (the cli.py behaviour)."""
    allowed = []
    for target in targets:
        reason = belt.scope.reason(target)
        if reason:
            belt.refusals.append({"tool": "engagement", "target": target,
                                  "reason": reason})
        else:
            allowed.append(target)
    return allowed


def _derive_from_transcript(recon, belt):
    """Same finding derivation bench.py uses for the baseline strategies."""
    for observation in belt.observations:
        belief = recon.beliefs[observation.target]
        if observation.tool == "port_scan":
            belief.scanned.add(observation.port)
            if observation.result == "open":
                belief.open_ports.add(observation.port)
            elif observation.result == "filtered":
                belief.filtered = True
        elif observation.detail:
            belief.banners[observation.port] = observation.detail
    recon._derive_findings()


class Lab:
    """Stateless: every run is a fresh seeded estate."""

    def run(self, payload):
        strategy = str(payload.get("strategy", "agent"))
        if strategy not in STRATEGIES:
            raise ValueError(f"strategy must be one of {', '.join(STRATEGIES)}")
        show_info = bool(payload.get("show_info", False))
        seed, hosts, budget, scope, net, belt = _build(payload)
        allowed = _admit(belt, net.address_space())
        ports = list(network_mod.TOP_PORTS)

        if strategy == "agent":
            recon = agent_mod.ReconAgent(belt, allowed)
            recon.run()
        else:
            try:
                if strategy == "sweep":
                    bench.run_sweep(net, belt, allowed, ports)
                else:
                    bench.run_random(net, belt, allowed, ports, seed=seed)
            except tools_mod.BudgetExhausted:
                pass
            recon = agent_mod.ReconAgent(belt, allowed)
            _derive_from_transcript(recon, belt)

        score = bench.score(net, belt, recon.findings)
        findings = [finding.to_dict() for finding in recon.findings
                    if show_info or finding.severity != "info"]
        return {
            "input": {
                "seed": seed, "hosts": hosts, "budget": budget,
                "scope": scope.to_dict(), "strategy": strategy,
                "show_info": show_info,
            },
            "summary": recon.summary(),
            "score": score,
            "findings": findings,
            "attack_surface": recon.attack_surface(),
            "decisions": recon.decisions,
            "refusals": belt.refusals,
            "transcript": belt.transcript(),
            "ground_truth": {
                "hosts": len(net.hosts),
                "services": len(net.describe()),
                "reachable": len(net.reachable_services()),
                "firewalled": sorted(host.address for host in net.hosts.values()
                                     if host.firewalled),
            },
            "tool_schema": belt.describe(),
        }

    def probe(self, payload):
        seed, hosts, budget, scope, net, belt = _build(payload)
        target = str(payload.get("target", "")).strip()
        port = _int(payload, "port", 80, 1, 65535)
        tool = str(payload.get("tool", "port_scan"))
        if tool not in ("port_scan", "banner_grab"):
            raise ValueError("tool must be port_scan or banner_grab")
        if not target:
            raise ValueError("target is required")
        try:
            if tool == "port_scan":
                observation = belt.port_scan(target, port)
            else:
                observation = belt.banner_grab(target, port)
        except tools_mod.OutOfScope as exc:
            return {
                "allowed": False,
                "reason": str(exc),
                "target": target,
                "port": port,
                "tool": tool,
                "probes": belt.probes,
                "refusals": belt.refusals,
            }
        return {
            "allowed": True,
            "observation": observation.to_dict(),
            "target": target,
            "port": port,
            "tool": tool,
            "probes": belt.probes,
            "remaining": belt.remaining,
            "refusals": belt.refusals,
        }

    def estate(self, query):
        seed = int(float((query.get("seed") or ["42"])[0]))
        hosts = int(float((query.get("hosts") or ["24"])[0]))
        if not 1 <= hosts <= 254:
            raise ValueError("hosts must be between 1 and 254")
        net = network_mod.SimulatedNetwork(seed=seed, hosts=hosts)
        services = sorted(net.describe(), key=lambda s: (s.host, s.port))
        return {
            "seed": seed,
            "hosts": len(net.hosts),
            "services": [vars(service) for service in services],
            "reachable": len(net.reachable_services()),
            "firewalled": sorted(host.address for host in net.hosts.values()
                                 if host.firewalled),
            "addresses": net.address_space(),
        }


class Handler(BaseHTTPRequestHandler):
    server_version = "ZeroReconUI/1.0"
    lab = None

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            sys.stderr.write("ui: " + (fmt % args) + "\n")

    def _send(self, status, body, content_type):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status, payload):
        self._send(status, json.dumps(payload), "application/json; charset=utf-8")

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError("request body too large")
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ValueError("request body is not valid JSON")
        if not isinstance(payload, dict):
            raise ValueError("request body must be a JSON object")
        return payload

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/":
            return self._static("index.html")
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if path == "/api/health":
            return self._json(200, {"ok": True, "service": "autonomous-recon-agent"})
        if path == "/api/estate":
            try:
                return self._json(200, {"ok": True,
                                        "estate": self.lab.estate(parse_qs(parsed.query))})
            except ValueError as exc:
                return self._json(400, {"ok": False, "error": str(exc)})
        if path.startswith("/ui/"):
            return self._static(unquote(path[len("/ui/"):]))
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if not path.startswith("/api/"):
            return self._json(404, {"ok": False, "error": "not found"})
        action = path[len("/api/"):].strip("/")
        if action not in ("run", "probe"):
            return self._json(404, {"ok": False, "error": "not found"})
        try:
            payload = self._read_json()
            result = getattr(self.lab, action)(payload)
            return self._json(200, {"ok": True, "result": result})
        except ValueError as exc:
            self._json(400, {"ok": False, "error": str(exc)})
        except Exception as exc:                       # noqa: BLE001 - report, don't crash
            sys.stderr.write(f"ui: {type(exc).__name__}: {exc}\n")
            self._json(500, {"ok": False, "error": f"{type(exc).__name__}: {exc}"})

    def _static(self, relative):
        try:
            target = (UI_DIR / relative).resolve()
        except OSError:
            return self._json(404, {"ok": False, "error": "not found"})
        if target != UI_DIR and UI_DIR not in target.parents:
            return self._json(404, {"ok": False, "error": "not found"})
        if not target.is_file():
            return self._json(404, {"ok": False, "error": "not found"})
        guessed = _MIME_TYPES.get(target.suffix.lower())
        if guessed is None:
            guessed = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
            if guessed.startswith("text/") or guessed in ("application/javascript",
                                                          "image/svg+xml"):
                guessed += "; charset=utf-8"
        self._send(200, target.read_bytes(), guessed)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="ZERO UI workbench for the autonomous recon agent")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser window")
    parser.add_argument("--verbose", action="store_true",
                        help="log every request to stderr")
    args = parser.parse_args(argv)

    Handler.lab = Lab()
    server = HTTPServer((args.host, args.port), Handler)
    server.verbose = args.verbose
    host, port = server.server_address[:2]
    url = f"http://{host}:{port}/"
    print(f"ZERO UI: autonomous-recon-agent on {url}", flush=True)
    print("Ctrl+C to stop.", flush=True)
    if not args.no_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
