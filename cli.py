"""Run a reconnaissance engagement against the simulated estate.

    python cli.py                                   # default engagement
    python cli.py --budget 500 --verbose            # watch it decide
    python cli.py --json --show-info                # the machine interface
    python cli.py --scope 10.4. --deny 10.4.1.9     # scope with an exclusion
    python cli.py --target 8.8.8.8                  # refused, and says why
    python cli.py --tools                           # the tool schema
    python cli.py --ground-truth                    # what was actually there

THERE IS NO REAL-NETWORK MODE, AND THAT IS DELIBERATE
-----------------------------------------------------
Every target is an address inside `network.SimulatedNetwork`. There is no
socket anywhere in this repository and no flag that produces one. A recon tool
that points at whatever string it is handed is a scanner, and a scanner aimed
at infrastructure you do not own is a crime in most jurisdictions regardless of
what you meant by it.

What *is* modelled faithfully is the control that matters professionally: the
engagement scope. `--scope` and `--deny` are default-deny, checked before any
tool runs, and a refusal is recorded in the report rather than silently
skipped. `--ground-truth` prints what the simulator actually contains, which is
the denominator `bench.py` scores against -- available here so the agent's
recall can be checked by hand rather than taken on trust.
"""

import argparse
import json
import sys

import agent as agent_mod
import network as network_mod
import tools as tools_mod


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--seed", type=int, default=42,
                    help="which simulated estate to generate")
    ap.add_argument("--hosts", type=int, default=24)
    ap.add_argument("--budget", type=int, default=250,
                    help="probes the engagement may spend")
    ap.add_argument("--scope", action="append",
                    help="address prefix inside the engagement; repeatable")
    ap.add_argument("--deny", action="append",
                    help="address prefix explicitly excluded; repeatable")
    ap.add_argument("--target", action="append",
                    help="scan only these addresses instead of the whole scope")
    ap.add_argument("--strategy", choices=("agent", "sweep", "random"),
                    default="agent")
    ap.add_argument("--show-info", action="store_true",
                    help="include informational findings (the service inventory)")
    ap.add_argument("--verbose", action="store_true",
                    help="print the agent's decisions as it makes them")
    ap.add_argument("--tools", action="store_true",
                    help="print the tool schema and exit")
    ap.add_argument("--ground-truth", action="store_true",
                    help="print what the simulated estate actually contains")
    ap.add_argument("--report", help="write the full JSON report to this path")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    net = network_mod.SimulatedNetwork(seed=args.seed, hosts=args.hosts)

    if args.tools:
        belt = tools_mod.ToolBelt(net)
        print(json.dumps(belt.describe(), indent=2))
        return 0

    if args.ground_truth:
        rows = sorted(net.describe(), key=lambda s: (s.host, s.port))
        firewalled = {h.address for h in net.hosts.values() if h.firewalled}
        if args.json:
            print(json.dumps({
                "services": [vars(s) for s in rows],
                "firewalled_hosts": sorted(firewalled),
                "reachable": len(net.reachable_services()),
            }, indent=2))
            return 0
        print(f"{len(rows)} services on {len(net.hosts)} hosts "
              f"({len(net.reachable_services())} reachable; "
              f"{len(firewalled)} host(s) firewalled)\n")
        for service in rows:
            mark = " [behind a firewall]" if service.host in firewalled else ""
            print(f"  {service.host}:{service.port:<6} {service.name:<14}"
                  f"{service.product} {service.version}{mark}")
        return 0

    scope = network_mod.Scope(allow=tuple(args.scope or ("10.4.",)),
                              deny=tuple(args.deny or ()))
    belt = tools_mod.ToolBelt(net, scope=scope, budget=args.budget)
    targets = args.target or net.address_space()

    # Out-of-scope targets are refused HERE, up front, and the refusal appears
    # in the report -- rather than being filtered out of the target list, which
    # would make a typo look like a clean run.
    allowed = []
    for target in targets:
        reason = scope.reason(target)
        if reason:
            belt.refusals.append({"tool": "engagement", "target": target,
                                  "reason": reason})
            print(f"refusing {target}: {reason}", file=sys.stderr)
        else:
            allowed.append(target)

    if not allowed:
        print("no targets remain inside the engagement scope", file=sys.stderr)
        if args.json:
            print(json.dumps({"scope": scope.to_dict(),
                              "refusals": belt.refusals,
                              "findings": []}, indent=2))
        return 2

    recon = agent_mod.ReconAgent(belt, allowed, verbose=args.verbose)
    if args.strategy == "agent":
        recon.run()
    else:
        import bench
        try:
            runner = (bench.run_sweep if args.strategy == "sweep"
                      else bench.run_random)
            runner(net, belt, allowed, list(network_mod.TOP_PORTS))
        except tools_mod.BudgetExhausted:
            pass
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

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(recon.to_dict(), fh, indent=2)

    if args.json:
        print(json.dumps(recon.to_dict(show_info=args.show_info), indent=2))
    else:
        print(recon.report(show_info=args.show_info))

    # Exit code is the CI contract: non-zero when something critical is open.
    critical = sum(1 for f in recon.findings if f.severity == "critical")
    return 2 if critical else 0


if __name__ == "__main__":
    sys.exit(main())
