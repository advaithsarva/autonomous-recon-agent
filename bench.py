"""Three recon strategies on the same estates, at the same probe budget.

    python bench.py
    python bench.py --budgets 100,250,500 --seeds 10 --json
    python bench.py --curve

THE BASELINE THAT WINS IF YOU LET IT
------------------------------------
    sweep       every port on every address, in `--top-ports` order, banner-
                grabbing whatever answers. This is `nmap -sV` and it is the
                right answer when probes are free: given enough budget it
                finds **everything**, and no adaptive strategy can beat that.
    random      uniformly sampled (host, port) pairs. The honest control for
                "is the agent's reasoning doing anything, or is any spread of
                probes across the estate enough?"
    agent       triage, identify, deepen, second look.

**Equal budget means equal probes.** A probe is one packet sent to a target:
what a defender sees, what rate limiting constrains, and what gets an
engagement noticed. CVE lookups are free for every strategy because they touch
no host.

WHAT IS SCORED
--------------
    identified      services whose banner was read -- the only ones that can
                    carry a CVE. This is the headline.
    open_found      open ports located but not necessarily identified
    critical/high   findings at those severities, which is what a client reads
    per_probe       identified / probes, the efficiency number

The denominator is `network.reachable_services()`, which **excludes hosts
behind a firewall**. Scoring against every service that exists would penalise
all three strategies equally for services no amount of probing can reveal, and
would be measuring the simulator's firewall rate rather than the search.

`--curve` sweeps the budget so the crossover is visible rather than asserted:
there is a budget above which the sweep wins, and the honest way to present
this project is to say where it is.
"""

import argparse
import json
import random
import statistics

import agent as agent_mod
import network as network_mod
import tools as tools_mod


def run_sweep(net, belt, targets, ports):
    """nmap-shaped: every port on every host, banner-grab what answers."""
    for address in targets:
        for port in ports:
            if belt.remaining <= 0:
                return
            observation = belt.port_scan(address, port)
            if observation.result == "open" and belt.remaining > 0:
                belt.banner_grab(address, port)


def run_random(net, belt, targets, ports, seed=0):
    """Uniform (host, port) sampling. The control for 'is the reasoning real?'"""
    rng = random.Random(seed)
    pairs = [(a, p) for a in targets for p in ports]
    rng.shuffle(pairs)
    for address, port in pairs:
        if belt.remaining <= 0:
            return
        observation = belt.port_scan(address, port)
        if observation.result == "open" and belt.remaining > 0:
            belt.banner_grab(address, port)


def identified_from(belt):
    """Services whose banner was actually read, from the transcript alone."""
    return {(o.target, o.port) for o in belt.observations
            if o.tool == "banner_grab" and o.detail}


def open_from(belt):
    return {(o.target, o.port) for o in belt.observations
            if o.tool == "port_scan" and o.result == "open"}


def score(net, belt, findings):
    real = {(s.host, s.port) for s in net.reachable_services()}
    identified = identified_from(belt) & real
    counts = {s: sum(1 for f in findings if f.severity == s)
              for s in agent_mod.SEVERITIES}
    return {
        "identified": len(identified),
        "reachable": len(real),
        "recall": len(identified) / len(real) if real else 1.0,
        "open_found": len(open_from(belt) & real),
        "probes": belt.probes,
        "per_probe": round(len(identified) / belt.probes, 4) if belt.probes else 0.0,
        "critical": counts["critical"],
        "high": counts["high"],
        "risk": sum({"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}[s] * c
                    for s, c in counts.items()),
    }


def one_trial(strategy, seed, budget, hosts):
    net = network_mod.SimulatedNetwork(seed=seed, hosts=hosts)
    belt = tools_mod.ToolBelt(net, budget=budget)
    targets = net.address_space()
    ports = list(network_mod.TOP_PORTS)

    if strategy == "agent":
        recon = agent_mod.ReconAgent(belt, targets, ports)
        recon.run()
        findings = recon.findings
    else:
        try:
            if strategy == "sweep":
                run_sweep(net, belt, targets, ports)
            else:
                run_random(net, belt, targets, ports, seed=seed)
        except tools_mod.BudgetExhausted:
            pass
        # Score the baselines through the SAME finding derivation, so the
        # comparison is about search strategy and not about who has a better
        # reporting layer.
        recon = agent_mod.ReconAgent(belt, targets, ports)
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
        findings = recon.findings
    return score(net, belt, findings)


STRATEGIES = ("sweep", "random", "agent")


def aggregate(rows):
    return {
        "recall": round(statistics.mean([r["recall"] for r in rows]), 4),
        "identified": round(statistics.mean([r["identified"] for r in rows]), 2),
        "reachable": round(statistics.mean([r["reachable"] for r in rows]), 2),
        "open_found": round(statistics.mean([r["open_found"] for r in rows]), 2),
        "per_probe": round(statistics.mean([r["per_probe"] for r in rows]), 4),
        "critical": round(statistics.mean([r["critical"] for r in rows]), 2),
        "high": round(statistics.mean([r["high"] for r in rows]), 2),
        "probes": round(statistics.mean([r["probes"] for r in rows]), 1),
        "worst_recall": round(min(r["recall"] for r in rows), 4),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--budget", type=int, default=250)
    ap.add_argument("--hosts", type=int, default=24)
    ap.add_argument("--budgets", help="comma-separated, for --curve")
    ap.add_argument("--curve", action="store_true",
                    help="sweep the budget to find where the sweep overtakes")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    if args.curve:
        budgets = [int(b) for b in (args.budgets or
                                    "100,200,300,400,600,800,1200").split(",")]
        curve = {}
        for budget in budgets:
            curve[budget] = {
                s: aggregate([one_trial(s, seed, budget, args.hosts)
                              for seed in range(1, args.seeds + 1)])
                for s in STRATEGIES}
        if args.json:
            print(json.dumps({"seeds": args.seeds, "curve": curve}, indent=2))
            return
        print(f"{args.seeds} estates of {args.hosts} hosts, recall by probe budget\n")
        print(f"{'budget':>8}" + "".join(f"{s:>10}" for s in STRATEGIES)
              + "   winner")
        for budget in budgets:
            row = curve[budget]
            ranked = sorted(STRATEGIES, key=lambda s: -row[s]["recall"])
            top = row[ranked[0]]["recall"]
            # Report a tie as a tie. Once every strategy has saturated the
            # estate they are all at the same number, and printing whichever
            # one `max` happened to return first invents a winner.
            tied = [s for s in STRATEGIES if abs(row[s]["recall"] - top) < 1e-4]
            best = "tie (saturated)" if len(tied) > 1 else ranked[0]
            print(f"{budget:>8}" + "".join(
                f"{row[s]['recall']:>10.4f}" for s in STRATEGIES)
                + f"   {best}")
        return

    report = {"seeds": args.seeds, "budget": args.budget, "hosts": args.hosts,
              "strategies": {}}
    for strategy in STRATEGIES:
        rows = [one_trial(strategy, seed, args.budget, args.hosts)
                for seed in range(1, args.seeds + 1)]
        report["strategies"][strategy] = aggregate(rows)

    if args.json:
        print(json.dumps(report, indent=2))
        return

    reachable = report["strategies"]["agent"]["reachable"]
    print(f"{args.seeds} estates of {args.hosts} hosts, probe budget "
          f"{args.budget}, mean {reachable} reachable services\n")
    print(f"{'':<8}{'recall':>9}{'ident':>8}{'worst':>9}{'open':>8}"
          f"{'crit':>7}{'high':>7}{'per probe':>11}")
    for strategy in STRATEGIES:
        row = report["strategies"][strategy]
        print(f"{strategy:<8}{row['recall']:>9.4f}{row['identified']:>8.2f}"
              f"{row['worst_recall']:>9.4f}{row['open_found']:>8.2f}"
              f"{row['critical']:>7.2f}{row['high']:>7.2f}{row['per_probe']:>11.4f}")


if __name__ == "__main__":
    main()
