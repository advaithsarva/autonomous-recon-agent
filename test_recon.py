"""One test per real bug, plus the two invariants.

    python test_recon.py

No pytest, no network, no credentials. There is no socket in this repository,
so this suite cannot reach anything even by accident. Runs in about a second.

`verify_suite_is_not_decorative()` re-installs the pre-fix strategy and asserts
the suite catches it.
"""

import sys

import agent as agent_mod
import bench
import network as network_mod
import tools as tools_mod

_results = []


def check(name):
    def wrap(fn):
        _results.append((name, fn))
        return fn
    return wrap


def estate(seed=42, hosts=24, budget=250, scope=None):
    net = network_mod.SimulatedNetwork(seed=seed, hosts=hosts)
    belt = tools_mod.ToolBelt(net, scope=scope, budget=budget)
    return net, belt


def run_agent(seed=42, hosts=24, budget=250, scope=None):
    net, belt = estate(seed, hosts, budget, scope)
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    return net, belt, recon


def identified(belt):
    return {(o.target, o.port) for o in belt.observations
            if o.tool == "banner_grab" and o.detail}


# --------------------------------------------------------------------------
# INVARIANT 1: scope
# --------------------------------------------------------------------------

@check("INVARIANT: no probe ever touches an address outside scope")
def _():
    net, belt = estate()
    scope = network_mod.Scope(allow=("10.4.1.",))
    belt.scope = scope
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    assert belt.observations, "nothing was probed at all"
    for observation in belt.observations:
        assert scope.contains(observation.target), \
            f"probed {observation.target}, which is outside {scope.to_dict()}"


@check("an out-of-scope target raises rather than returning a result")
def _():
    net, belt = estate()
    for target in ("192.168.1.1", "8.8.8.8", "10.5.1.1", "example.com", ""):
        try:
            belt.port_scan(target, 80)
        except tools_mod.OutOfScope:
            pass
        else:
            raise AssertionError(f"{target!r} was scanned; it should have been refused")
    assert belt.probes == 0, "a refused probe was still charged to the budget"
    assert len(belt.refusals) == 5


@check("scope is default-deny, not default-allow")
def _():
    # The failure this prevents: an empty or mistyped allow list silently
    # permitting the entire internet.
    empty = network_mod.Scope(allow=())
    assert not empty.contains("10.4.1.1")
    assert not empty.contains("anything")
    assert empty.reason("10.4.1.1")


@check("scope parses addresses; hostnames and look-alikes are never in scope")
def _():
    # The failure this prevents: str.startswith treating "10.4.evil.com" as
    # inside 10.4. and a deny of 10.4.1.1 also blocking 10.4.1.100.
    scope = network_mod.Scope(allow=("10.4.",), deny=("10.4.1.1",))
    assert scope.contains("10.4.7.7")
    for bad in ("10.4.evil.com", "10.40.0.1", "10.4", "10.4.1.1", "10.4.1.1 ",
                "::ffff:10.4.7.7x", "", "localhost"):
        assert not scope.contains(bad), f"{bad!r} wrongly in scope"
    assert scope.contains("10.4.1.100"), "deny of one host blocked a different host"
    assert not scope.contains("10.4.1.1")
    assert scope.reason("10.4.evil.com")
    cidr = network_mod.Scope(allow=("10.4.1.0/24",))
    assert cidr.contains("10.4.1.200") and not cidr.contains("10.4.2.1")
    try:
        network_mod.Scope(allow=("10.4.x.",))
    except ValueError:
        pass
    else:
        raise AssertionError("a malformed scope entry must fail at construction")


@check("an explicit exclusion beats the inclusion list")
def _():
    scope = network_mod.Scope(allow=("10.4.",), deny=("10.4.1.9",))
    assert scope.contains("10.4.1.8")
    assert not scope.contains("10.4.1.9")
    assert "explicitly excluded" in scope.reason("10.4.1.9")

    net, belt = estate(scope=scope)
    recon = agent_mod.ReconAgent(belt, [a for a in net.address_space()])
    recon.run()
    assert all(o.target != "10.4.1.9" for o in belt.observations)


@check("the budget is enforced, and a refusal is not charged to it")
def _():
    net, belt = estate(budget=40)
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    assert belt.probes <= 40, belt.probes
    try:
        belt.port_scan("10.4.1.1", 12345)
    except tools_mod.BudgetExhausted:
        pass
    else:
        raise AssertionError("overspent the budget")


# --------------------------------------------------------------------------
# INVARIANT 2: evidence
# --------------------------------------------------------------------------

@check("INVARIANT: every finding carries the observations that produced it")
def _():
    net, belt, recon = run_agent()
    assert recon.findings
    transcript = {(o.tool, o.target, o.port, o.result) for o in belt.observations}
    for finding in recon.findings:
        assert finding.evidence, f"{finding.title} has no evidence"
        for observation in finding.evidence:
            key = (observation.tool, observation.target, observation.port,
                   observation.result)
            assert key in transcript, \
                f"{finding.title} cites an observation that was never made"


@check("a finding cannot be constructed without evidence")
def _():
    net, belt, recon = run_agent(budget=60)
    before = len(recon.findings)
    result = recon._record("critical", "invented", "10.4.1.1", 80, "no basis", [])
    assert result is None
    assert len(recon.findings) == before


@check("every CVE finding names a version the agent actually read")
def _():
    net, belt, recon = run_agent(budget=400)
    cves = [f for f in recon.findings if f.cve]
    assert cves, "no CVE findings at all; the table or the matcher is broken"
    banners = {(o.target, o.port): o.detail for o in belt.observations
               if o.tool == "banner_grab" and o.detail}
    for finding in cves:
        detail = banners.get((finding.target, finding.port))
        assert detail, f"{finding.cve} on a port whose banner was never read"
        assert detail["version"] in finding.title, finding.title


# --------------------------------------------------------------------------
# the search strategy
# --------------------------------------------------------------------------

@check("the agent beats a sweep at a constrained budget")
def _():
    # If it did not, the project would be a worse nmap.
    for seed in (1, 2, 3, 4, 5):
        agent_score = bench.one_trial("agent", seed, 250, 24)
        sweep_score = bench.one_trial("sweep", seed, 250, 24)
        assert agent_score["recall"] > sweep_score["recall"], \
            f"seed {seed}: agent {agent_score['recall']:.3f} " \
            f"<= sweep {sweep_score['recall']:.3f}"


@check("the agent beats random sampling, so the reasoning is doing something")
def _():
    # The control that matters: spreading probes around is most of the win, so
    # the agent has to beat a strategy that only does that.
    wins = 0
    for seed in range(1, 9):
        if (bench.one_trial("agent", seed, 250, 24)["recall"]
                > bench.one_trial("random", seed, 250, 24)["recall"]):
            wins += 1
    assert wins >= 7, f"agent beat random on only {wins}/8 estates"


@check("the agent never loses to a sweep at a LARGE budget")
def _():
    # THE bug this exists for. The prioritiser writes off hosts that answered
    # nothing in triage, so the agent used to simply stop -- recall 0.8274 at
    # budget 800 and the same 0.8274 at 1200, while a dumb sweep reached 0.9650
    # and overtook it. An adaptive strategy must degrade to the exhaustive one
    # it approximates rather than protecting a heuristic.
    for seed in (1, 2, 3):
        agent_score = bench.one_trial("agent", seed, 1400, 24)
        sweep_score = bench.one_trial("sweep", seed, 1400, 24)
        assert agent_score["recall"] >= sweep_score["recall"] - 1e-9, \
            f"seed {seed}: agent {agent_score['recall']:.4f} " \
            f"< sweep {sweep_score['recall']:.4f} at a large budget"


@check("a filtered host is abandoned, not probed 44 times")
def _():
    # The most expensive available mistake: paying 40 more probes to learn the
    # same thing 40 more times.
    net, belt = estate(seed=42, budget=600)
    firewalled = [h.address for h in net.hosts.values() if h.firewalled]
    assert firewalled, "this estate has no firewalled host; the test proves nothing"
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    for address in firewalled:
        spent = sum(1 for o in belt.observations if o.target == address)
        assert spent <= 3, f"{address} is filtered and cost {spent} probes"


@check("a banner grab is never spent on a closed port")
def _():
    net, belt, recon = run_agent(budget=400)
    for observation in belt.observations:
        if observation.tool != "banner_grab":
            continue
        opened = any(o.tool == "port_scan" and o.target == observation.target
                     and o.port == observation.port and o.result == "open"
                     for o in belt.observations)
        assert opened, \
            f"grabbed a banner on {observation.target}:{observation.port} " \
            f"without ever seeing it open"


@check("open ports found are open ports identified")
def _():
    # Before `_identify` existed the agent finished a 250-probe budget having
    # found 35 open ports and read 18 banners -- buying lottery tickets while
    # holding uncashed winnings.
    net, belt, recon = run_agent(budget=250)
    found = sum(len(b.open_ports) for b in recon.beliefs.values())
    named = sum(len(b.banners) for b in recon.beliefs.values())
    assert named >= found - 1, f"{found} open ports, only {named} identified"


@check("triage covers the whole address space before deepening anywhere")
def _():
    # Depth-first spends the entire budget on the first few addresses.
    net, belt = estate(budget=250)
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    touched = {o.target for o in
               belt.observations[:agent_mod.TRIAGE_PORTS * len(net.hosts)]}
    assert len(touched) == len(net.hosts), \
        f"only {len(touched)} of {len(net.hosts)} addresses were triaged"


# --------------------------------------------------------------------------
# detection quality
# --------------------------------------------------------------------------

@check("an unauthenticated service is critical even with no CVE")
def _():
    # The finding that actually gets an assessor in needs no exploit at all.
    net, belt, recon = run_agent(budget=800)
    redis = [f for f in recon.findings
             if "redis" in f.title and "without authentication" in f.title]
    assert redis, [f.title for f in recon.findings if f.severity == "critical"]
    assert all(f.severity == "critical" for f in redis)


@check("severities are ordered, and the report leads with the worst")
def _():
    net, belt, recon = run_agent(budget=600)
    order = [agent_mod.SEVERITY_ORDER[f.severity] for f in recon.findings]
    assert order == sorted(order), "findings are not sorted by severity"


@check("no findings are invented on an empty estate")
def _():
    net = network_mod.SimulatedNetwork(seed=42, hosts=3)
    for host in net.hosts.values():
        host.services.clear()
        host.firewalled = False
    belt = tools_mod.ToolBelt(net, budget=300)
    recon = agent_mod.ReconAgent(belt, net.address_space())
    recon.run()
    real = [f for f in recon.findings if f.severity != "info"]
    assert real == [], [f.render() for f in real]


@check("the CVE table matches on version prefix, not on substring")
def _():
    net, belt = estate()
    assert belt.cve_lookup("vsftpd", "2.3.4"), "known-vulnerable version not matched"
    assert not belt.cve_lookup("vsftpd", "3.0.5"), "patched version matched a CVE"
    assert not belt.cve_lookup("OpenSSH", "9.6p1")
    assert belt.cve_lookup("OpenSSH", "6.6.1p1")
    assert not belt.cve_lookup("NotAProduct", "1.0")


@check("cve_lookup costs no probe, because it touches no host")
def _():
    net, belt = estate()
    before = belt.probes
    for _ in range(50):
        belt.cve_lookup("OpenSSH", "6.6.1p1")
    assert belt.probes == before


@check("the transcript is complete and replayable")
def _():
    net, belt, recon = run_agent(budget=200)
    transcript = belt.transcript()
    assert len(transcript) == belt.probes == len(belt.observations)
    assert all("tool" in row and "target" in row for row in transcript)


@check("the report is ascii and answers what/where/why")
def _():
    net, belt, recon = run_agent(budget=400)
    text = recon.report()
    assert text.isascii(), "non-ascii in a report that has to print on Windows"
    for expected in ("scope", "probes", "findings", "evidence"):
        assert expected in text, expected


# --------------------------------------------------------------------------
# Phase 5: prove the suite fails on the code it was written against
# --------------------------------------------------------------------------

def _old_run(self):
    """The pre-fix loop: no _identify pass, no _exhaust fallback."""
    try:
        self._triage()
        self._deepen()
        self._second_look()
    except tools_mod.BudgetExhausted as exhausted:
        self._note(f"stopped: {exhausted}")
    self._derive_findings()
    return self.findings


REGRESSIONS = {
    "run": (_old_run, ("open ports found are open ports identified",
                       "the agent never loses to a sweep at a LARGE budget")),
}


def verify_suite_is_not_decorative():
    by_name = dict(_results)
    lines, total = [], 0
    for name, (old, targets) in REGRESSIONS.items():
        original = getattr(agent_mod.ReconAgent, name)
        setattr(agent_mod.ReconAgent, name, old)
        try:
            caught = 0
            for target in targets:
                try:
                    by_name[target]()
                except AssertionError:
                    caught += 1
        finally:
            setattr(agent_mod.ReconAgent, name, original)
        total += caught
        lines.append(f"  pre-fix ReconAgent.{name:<6} "
                     f"{caught}/{len(targets)} of its tests fail")
    return lines, total


def main():
    failed = 0
    for name, fn in _results:
        try:
            fn()
            print(f"PASS  {name}")
        except AssertionError as exc:
            failed += 1
            print(f"FAIL  {name}\n      {exc}")
    print(f"\n{len(_results) - failed}/{len(_results)} passed")

    print("\nagainst the pre-fix strategy:")
    lines, caught = verify_suite_is_not_decorative()
    print("\n".join(lines))
    if caught < len(REGRESSIONS):
        print("the suite does not detect the bug it was written for")
        failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
