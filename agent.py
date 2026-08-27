"""The recon loop: plan, probe, update belief, decide again, report.

WHAT MAKES THIS AN AGENT AND NOT A FOR-LOOP
-------------------------------------------
A scanner sweeps: every port on every address, in a fixed order, ignoring
everything it learns on the way. It finds everything, and it costs
`hosts x ports` probes -- which on a real engagement is the difference between
a scan that finishes and one that gets you rate-limited, detected, or thrown
off the network at hour two.

This agent has a **probe budget** and has to decide what to spend it on. Every
observation changes what the next probe should be, and the decisions that
matter are all information-theoretic rather than clever:

    a host that answered on 3 of 4 common ports is dense -- keep going there
    a host silent on 4 common ports is probably empty -- stop paying for it
    a `filtered` result means a firewall, and no amount of further probing
      will get past it -- abandon the host entirely, do not spend 40 probes
      proving the firewall is still there
    an OPEN port is worth a banner grab; a closed one never is
    a banner with a version is worth a free CVE lookup

`bench.py` measures whether that reasoning is worth anything against a sweep
and against random sampling at the same budget. It is entirely possible for an
adaptive strategy to lose -- adaptivity costs the probes it spends learning --
and the numbers are reported either way.

THE INVARIANT
-------------
**Every finding carries the observations that produced it.**

A finding with no evidence is an assertion, and an assertion in a security
report is worse than nothing: someone acts on it. `Finding.evidence` is a list
of `Observation`s, `_record` is the only constructor, and it will not build a
finding without at least one. The report prints the evidence under each
finding so a reader can check the claim rather than trust it.
"""

import json
from dataclasses import dataclass, field

import tools as tools_mod
from tools import BudgetExhausted, UNAUTHENTICATED_BY_DEFAULT

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_ORDER = {s: i for i, s in enumerate(SEVERITIES)}

# How many common ports to try before deciding a host is empty. Three is the
# smallest number that is not a coin flip: a live host with any service at all
# has a good chance of answering on at least one of 80/443/22.
TRIAGE_PORTS = 4
# A host that answered nothing in triage still gets this many extra probes if
# budget remains -- services do hide on odd ports, and the cost of never
# looking is a missed finding rather than a wasted probe.
SECOND_LOOK = 3


@dataclass
class Finding:
    severity: str
    title: str
    target: str
    port: int = None
    detail: str = ""
    evidence: list = field(default_factory=list)
    cve: str = None

    def to_dict(self):
        return {"severity": self.severity, "title": self.title,
                "target": self.target, "port": self.port,
                "detail": self.detail,
                **({"cve": self.cve} if self.cve else {}),
                "evidence": [o.to_dict() for o in self.evidence]}

    def render(self):
        where = f"{self.target}:{self.port}" if self.port else self.target
        lines = [f"[{self.severity:<8}] {where}  {self.title}"]
        if self.detail:
            lines.append(f"           {self.detail}")
        for observation in self.evidence:
            lines.append(f"           evidence: {observation.summary()}")
        return "\n".join(lines)


@dataclass
class HostBelief:
    """What the agent currently thinks about one address, and why.

    Explicitly a *belief*, not a fact: it is built only from observations the
    agent paid for. It never consults the network's ground truth, which is the
    whole reason the search problem exists.
    """
    address: str
    scanned: set = field(default_factory=set)
    open_ports: set = field(default_factory=set)
    banners: dict = field(default_factory=dict)
    filtered: bool = False
    triaged: bool = False

    @property
    def density(self):
        """Open ports as a fraction of ports tried. The prioritisation signal."""
        return len(self.open_ports) / len(self.scanned) if self.scanned else 0.0

    @property
    def looks_empty(self):
        return self.triaged and not self.open_ports


class ReconAgent:
    """Budget-constrained adaptive reconnaissance over a scoped address space."""

    def __init__(self, belt, targets, ports=None, verbose=False):
        self.belt = belt
        # Targets are filtered against scope HERE, before the loop starts, and
        # each refusal is recorded. The gate in `tools.ToolBelt` stays as the
        # hard backstop -- but it *raises*, which unwinds the whole engagement,
        # so an agent handed a target list containing one excluded address
        # would abort rather than scan the other twenty-three. Defence in
        # depth: the agent never constructs an out-of-scope call, and the gate
        # is what makes that a guarantee rather than an intention.
        self.targets, self.out_of_scope = [], []
        for target in targets:
            reason = belt.scope.reason(target)
            if reason:
                self.out_of_scope.append(target)
                belt.refusals.append({"tool": "engagement", "target": target,
                                      "reason": reason})
            else:
                self.targets.append(target)
        self.ports = list(ports or tools_mod.network_mod.TOP_PORTS)
        self.beliefs = {address: HostBelief(address) for address in self.targets}
        self.findings = []
        self.decisions = []
        self.verbose = verbose

    # -- the loop --------------------------------------------------------

    def run(self):
        """Triage, then spend what is left on whatever looks most productive."""
        try:
            self._triage()
            self._identify()
            self._deepen()
            self._identify()
            self._second_look()
            self._exhaust()
            self._identify()
        except BudgetExhausted as exhausted:
            self._note(f"stopped: {exhausted}")
        self._derive_findings()
        return self.findings

    def _triage(self):
        """One cheap pass: a few common ports on every address.

        Breadth before depth, and this ordering is the single most important
        decision in the whole strategy. Depth-first -- sweeping every port on
        host 1 before touching host 2 -- spends the entire budget on the first
        few addresses, and on an estate where a third of the space is empty
        that is most of the budget spent proving nothing is there.
        """
        for port in self.ports[:TRIAGE_PORTS]:
            for address in self.targets:
                belief = self.beliefs[address]
                if belief.filtered:
                    continue
                self._scan(address, port)
        for belief in self.beliefs.values():
            belief.triaged = True
        self._note(f"triage complete: {sum(1 for b in self.beliefs.values() if b.open_ports)}"
                   f" of {len(self.targets)} addresses answered, "
                   f"{self.belt.probes} probes spent")

    def _identify(self):
        """Read banners on every open port that has none yet.

        Runs immediately after triage and again after deepening, and the
        ordering is worth defending. A banner grab on a KNOWN-open port is the
        highest-value probe available: it is certain to return something, and a
        version string is what turns "8080 is open" into a CVE with a severity.
        A port scan on an untried port is a gamble that mostly returns
        "closed".

        Before this pass existed the agent finished a 250-probe budget having
        found 35 open ports and identified 18 of them -- it kept buying
        lottery tickets while holding uncashed winnings.
        """
        for address in self.targets:
            belief = self.beliefs[address]
            if belief.filtered:
                continue
            for port in sorted(belief.open_ports):
                if port in belief.banners or self.belt.remaining <= 0:
                    continue
                self._grab(address, port)

    def _deepen(self):
        """Spend the rest on hosts in descending order of what they have paid out.

        Re-sorted on every probe rather than fixed up front, because density is
        the thing being learned: a host that opens its fifth port moves ahead of
        one that has opened none since triage.
        """
        while self.belt.remaining > 0:
            target = self._next_target()
            if target is None:
                break
            address, port = target
            observation = self._scan(address, port)
            if observation.result == "open" and self.belt.remaining > 0:
                # An open port is the only thing worth a banner grab. Grabbing
                # on closed ports doubles the cost of a sweep for nothing.
                self._grab(address, port)

    def _next_target(self):
        """The highest-value untried (host, port) pair, or None.

        Score = how productive this host has been x how common this port is.
        Deliberately simple: the win comes from *not probing dead hosts*, not
        from a sophisticated acquisition function, and a complicated score
        would be harder to defend than the 8% it might add.
        """
        best, best_score = None, -1.0
        for address in self.targets:
            belief = self.beliefs[address]
            if belief.filtered or belief.looks_empty:
                continue
            for rank, port in enumerate(self.ports):
                if port in belief.scanned:
                    continue
                # +1 so a host with one open port is not merely twice as
                # interesting as one with none -- it is on a different footing.
                score = (len(belief.open_ports) + 1) / (rank + 4)
                if score > best_score:
                    best, best_score = (address, port), score
                break        # only the next untried port per host is a candidate
        return best

    def _second_look(self):
        """Leftover budget goes to hosts triage wrote off.

        Triage is four probes; a host running one service on an unusual port
        answers none of them. If budget survives the productive hosts, the
        cheapest remaining information is a few more ports on the quiet ones --
        and this is where the strategy risks losing to a sweep, so it goes last
        and only with what is left over.
        """
        quiet = [b for b in self.beliefs.values() if b.looks_empty and not b.filtered]
        for offset in range(SECOND_LOOK):
            for belief in quiet:
                if self.belt.remaining <= 0:
                    return
                remaining = [p for p in self.ports if p not in belief.scanned]
                if not remaining:
                    continue
                observation = self._scan(belief.address, remaining[0])
                if observation.result == "open" and self.belt.remaining > 0:
                    self._grab(belief.address, remaining[0])

    def _exhaust(self):
        """Leftover budget goes on a plain sweep of whatever is untried.

        THE BUG THIS EXISTS FOR
        -----------------------
        Without it the agent *plateaued*. Its prioritisation writes off hosts
        that answered nothing in triage, so once the productive hosts were
        fully enumerated it simply stopped -- recall 0.8274 at a budget of 800
        and **the same 0.8274 at 1200**, while a dumb sweep reached 0.9650 and
        overtook it. The agent was leaving budget on the table to protect a
        heuristic.

        An adaptive strategy should never lose to the exhaustive one it is
        approximating. When there is budget left and nothing clever to spend it
        on, the correct move is to stop being clever: sweep the remainder in
        order, which makes the agent dominate the sweep at every budget instead
        of only at small ones.

        Filtered hosts stay excluded -- that is not a heuristic, it is a fact
        the agent paid to learn.
        """
        for port in self.ports:
            for address in self.targets:
                if self.belt.remaining <= 0:
                    return
                belief = self.beliefs[address]
                if belief.filtered or port in belief.scanned:
                    continue
                observation = self._scan(address, port)
                if observation.result == "open" and self.belt.remaining > 0:
                    self._grab(address, port)

    # -- probing ---------------------------------------------------------

    def _scan(self, address, port):
        observation = self.belt.port_scan(address, port)
        belief = self.beliefs[address]
        belief.scanned.add(port)
        if observation.result == "open":
            belief.open_ports.add(port)
        elif observation.result == "filtered":
            # A firewall does not stop being a firewall. Continuing to probe
            # here is the single most expensive mistake available: 40 more
            # probes to learn the same thing 40 more times.
            if not belief.filtered:
                self._note(f"{address} is filtered; abandoning it")
            belief.filtered = True
        return observation

    def _grab(self, address, port):
        observation = self.belt.banner_grab(address, port)
        if observation.detail:
            self.beliefs[address].banners[port] = observation.detail
        return observation

    def _note(self, text):
        self.decisions.append({"probes": self.belt.probes, "note": text})
        if self.verbose:
            print(f"  [{self.belt.probes:>4} probes] {text}")

    # -- findings --------------------------------------------------------

    def _derive_findings(self):
        """Turn beliefs into findings, each carrying its evidence.

        Runs at the end rather than inline so that a finding is derived from
        the complete observation set. Deriving inline produced duplicates when
        a host was revisited, and duplicate findings in a report are how a
        reader learns to skim it.
        """
        by_target = {}
        for observation in self.belt.observations:
            by_target.setdefault((observation.target, observation.port), []).append(observation)

        for address in self.targets:
            belief = self.beliefs[address]
            if belief.filtered:
                self._record("info", "host is firewalled", address, None,
                             "every probe returned filtered; the service inventory "
                             "behind it is unknown and further probing will not "
                             "reveal it",
                             by_target.get((address, sorted(belief.scanned)[0]), [])
                             if belief.scanned else [])
                continue

            for port in sorted(belief.open_ports):
                evidence = by_target.get((address, port), [])
                detail = belief.banners.get(port)
                if not detail:
                    self._record("info", "open port, service unidentified",
                                 address, port,
                                 "port answered but no banner was read (budget)",
                                 evidence)
                    continue

                service, product = detail["service"], detail["product"]
                version = detail["version"]
                self._record("info", f"{service} {product} {version}",
                             address, port, "service identified from its banner",
                             evidence)

                exposure = UNAUTHENTICATED_BY_DEFAULT.get(service)
                if exposure:
                    severity, summary = exposure
                    self._record(severity,
                                 f"{service} exposed without authentication",
                                 address, port, summary, evidence)

                for match in self.belt.cve_lookup(product, version):
                    self._record(match["severity"], f"{product} {version}: {match['cve']}",
                                 address, port, match["summary"], evidence,
                                 cve=match["cve"])

        self.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity],
                                          f.target, f.port or 0))

    def _record(self, severity, title, target, port, detail, evidence, cve=None):
        """The only way a Finding is constructed, and it requires evidence."""
        if not evidence:
            return None
        finding = Finding(severity=severity, title=title, target=target,
                          port=port, detail=detail, evidence=list(evidence),
                          cve=cve)
        self.findings.append(finding)
        return finding

    # -- reporting -------------------------------------------------------

    def attack_surface(self):
        """The map: which hosts, which services, how they were classified."""
        return {
            address: {
                "open_ports": sorted(belief.open_ports),
                "services": {port: detail["service"]
                             for port, detail in belief.banners.items()},
                "filtered": belief.filtered,
                "ports_tried": len(belief.scanned),
                "density": round(belief.density, 3),
            }
            for address, belief in sorted(self.beliefs.items())
            if belief.open_ports or belief.filtered
        }

    def summary(self):
        counts = {s: sum(1 for f in self.findings if f.severity == s)
                  for s in SEVERITIES}
        live = [b for b in self.beliefs.values() if b.open_ports]
        return {
            "addresses_in_scope": len(self.targets),
            "probes_spent": self.belt.probes,
            "probe_budget": self.belt.budget,
            "hosts_with_open_ports": len(live),
            "services_identified": sum(len(b.banners) for b in self.beliefs.values()),
            "open_ports_found": sum(len(b.open_ports) for b in self.beliefs.values()),
            "findings": len(self.findings),
            "by_severity": counts,
            "risk_score": sum(
                {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}[f.severity]
                for f in self.findings),
            "out_of_scope_refusals": len(self.belt.refusals),
        }

    def report(self, show_info=False):
        summary = self.summary()
        lines = [
            f"scope        {self.belt.scope.to_dict()}",
            f"probes       {summary['probes_spent']} of {summary['probe_budget']}",
            f"surface      {summary['hosts_with_open_ports']} live hosts, "
            f"{summary['open_ports_found']} open ports, "
            f"{summary['services_identified']} services identified",
            f"findings     " + "  ".join(
                f"{s}: {summary['by_severity'][s]}" for s in SEVERITIES),
            f"risk score   {summary['risk_score']}",
            "",
        ]
        for finding in self.findings:
            if finding.severity == "info" and not show_info:
                continue
            lines.append(finding.render())
        if self.belt.refusals:
            lines.append("")
            lines.append(f"refused {len(self.belt.refusals)} out-of-scope target(s):")
            for refusal in self.belt.refusals[:5]:
                lines.append(f"  {refusal['target']}: {refusal['reason']}")
        return "\n".join(lines)

    def to_dict(self, show_info=True):
        return {
            "scope": self.belt.scope.to_dict(),
            "summary": self.summary(),
            "attack_surface": self.attack_surface(),
            "findings": [f.to_dict() for f in self.findings
                         if show_info or f.severity != "info"],
            "decisions": self.decisions,
            "refusals": self.belt.refusals,
        }
