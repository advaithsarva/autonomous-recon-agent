"""The tool belt, the scope gate every call passes through, and the CVE table.

THE INVARIANT
-------------
**No tool touches an address outside the engagement scope, and every probe is
counted.**

Both halves are load-bearing and neither is decoration.

*Scope* is the control that matters in real security work. An engagement has a
signed scope document; probing outside it is a crime and a career, regardless
of intent, and "the tool wandered off the subnet" has never been an accepted
defence. So scope is not a filter applied to results and not a flag the caller
may pass -- it is checked inside `ToolBelt._gate` before any tool does
anything, it is default-deny (an address matching neither allow nor deny lists
is refused), and a refusal is *recorded* rather than silently skipped. The
agent cannot construct a call that bypasses it, because there is exactly one
place a probe happens.

*Counting* is what makes the project measurable. Recon is a search under a
budget: the interesting question is not "can you find the services" -- sweep
everything and you will -- it is "how much did you find per probe spent".
`ToolBelt.probes` is the denominator in every number in RESULTS.md, and a tool
that forgot to increment it would make the agent look arbitrarily good.

WHAT IS NOT HERE
----------------
The spec lists `capture_traffic` and `ja3_fingerprint`. Neither is implemented.
JA3 is a hash over the TLS ClientHello's cipher suites and extensions; without
real captured traffic there is nothing to hash, and returning a plausible-
looking hex string would be inventing evidence -- which, in a tool whose entire
output is evidence, is the one unforgivable thing. RESULTS.md lists them as not
implemented.
"""

from dataclasses import dataclass, field

import network as network_mod


class OutOfScope(Exception):
    """Raised, not returned. A scope violation is not a normal outcome.

    Every other failure here -- a closed port, an unreachable host, a banner
    that will not parse -- is ordinary and returns a value. Going outside the
    engagement is different in kind, so it is the one thing that unwinds the
    call stack rather than being recorded and moved past.
    """


# product -> [(version_prefix, cve, severity, summary)]
#
# A hand-written table of well-known issues, matched by version PREFIX. Real
# tooling queries NVD; this is offline on purpose -- see RESULTS.md, which
# states plainly that this is a demonstration table of 12 entries and not a
# vulnerability database.
CVE_TABLE = {
    "OpenSSH": [
        ("6.6", "CVE-2016-0777", "high",
         "roaming client can be made to leak private key material"),
        ("7.4", "CVE-2018-15473", "medium",
         "username enumeration via malformed authentication request"),
    ],
    "vsftpd": [
        ("2.3.4", "CVE-2011-2523", "critical",
         "backdoor in the 2.3.4 tarball opens a root shell on port 6200"),
    ],
    "Apache": [
        ("2.4.29", "CVE-2021-41773", "critical",
         "path traversal and remote code execution with mod_cgi enabled"),
    ],
    "nginx": [
        ("1.14", "CVE-2019-20372", "medium",
         "request smuggling via error_page response splitting"),
    ],
    "Samba": [
        ("3.6", "CVE-2017-7494", "critical",
         "remote code execution from a writable share (SambaCry)"),
    ],
    "Redis": [
        ("4.0", "CVE-2022-0543", "critical",
         "Lua sandbox escape leading to remote code execution"),
    ],
    "MySQL": [
        ("5.5", "CVE-2016-6662", "high",
         "malicious configuration write leads to privilege escalation"),
    ],
    "Elasticsearch": [
        ("1.7", "CVE-2015-1427", "critical",
         "Groovy scripting sandbox bypass, remote code execution"),
    ],
    "MongoDB": [
        ("3.4", "CVE-2017-15535", "high",
         "no authentication by default in this deployment lineage"),
    ],
    "memcached": [
        ("1.4", "CVE-2018-1000115", "high",
         "UDP amplification: usable as a reflector in DDoS attacks"),
    ],
    "Docker": [
        ("17.", "CVE-2019-5736", "critical",
         "container escape by overwriting the host runc binary"),
    ],
    "PostgreSQL": [
        ("9.6", "CVE-2019-10164", "high",
         "stack buffer overflow in SCRAM authentication"),
    ],
}

# Services that should never be exposed without authentication. This is a
# configuration finding rather than a CVE, and it is usually the one that
# actually gets an assessor in -- an open Redis or Docker socket needs no
# exploit at all.
UNAUTHENTICATED_BY_DEFAULT = {
    "redis": ("critical", "Redis accepts unauthenticated commands by default; "
                          "exposure permits arbitrary key read/write and, via "
                          "CONFIG SET, file write"),
    "memcached": ("high", "memcached has no authentication and is trivially "
                          "usable as a DDoS amplifier"),
    "docker": ("critical", "an exposed Docker API socket is root on the host, "
                           "with no exploit required"),
    "mongodb": ("high", "MongoDB deployments of this lineage bind without "
                        "authentication by default"),
    "elasticsearch": ("high", "Elasticsearch exposes cluster and index data "
                              "without authentication in default builds"),
    "vnc": ("high", "VNC exposed to the network; password strength is the only "
                    "control and it is often absent"),
}


@dataclass
class Observation:
    """One probe and what it returned. The unit of evidence.

    Every finding carries the observations that produced it, so a reader can
    check the claim rather than trust it. A finding with no observation behind
    it is an assertion, and `agent.py` cannot construct one.
    """
    tool: str
    target: str
    port: int = None
    result: str = None
    detail: dict = field(default_factory=dict)

    def to_dict(self):
        out = {"tool": self.tool, "target": self.target, "result": self.result}
        if self.port is not None:
            out["port"] = self.port
        if self.detail:
            out["detail"] = self.detail
        return out

    def summary(self):
        where = f"{self.target}:{self.port}" if self.port is not None else self.target
        return f"{self.tool}({where}) -> {self.result}"


class ToolBelt:
    """Everything the agent is allowed to do, and the only place a probe happens.

    Deliberately shaped like an MCP tool server: a fixed set of named
    operations with typed arguments, a gate in front of all of them, and a
    transcript. `describe()` is the schema an agent would be handed.
    """

    def __init__(self, network, scope=None, budget=400):
        self.network = network
        self.scope = scope or network_mod.Scope()
        self.budget = budget
        self.probes = 0
        self.observations = []
        self.refusals = []

    # -- the gate --------------------------------------------------------

    def _gate(self, tool, target):
        reason = self.scope.reason(target)
        if reason:
            self.refusals.append({"tool": tool, "target": target, "reason": reason})
            raise OutOfScope(reason)
        if self.probes >= self.budget:
            raise BudgetExhausted(
                f"probe budget of {self.budget} is spent; "
                f"{len(self.observations)} observations recorded")

    def _spend(self, observation):
        self.probes += 1
        self.observations.append(observation)
        return observation

    @property
    def remaining(self):
        return max(self.budget - self.probes, 0)

    # -- the tools -------------------------------------------------------

    def port_scan(self, target, port):
        """One TCP connect probe. Costs one probe, returns open/closed/filtered."""
        self._gate("port_scan", target)
        result = self.network.probe_port(target, port)
        return self._spend(Observation("port_scan", target, port, result))

    def banner_grab(self, target, port):
        """Read the service banner. Costs one probe and only pays off on an open port.

        Kept separate from `port_scan` on purpose: it is the decision that
        separates a good strategy from a bad one. Banner-grabbing every port
        you scan doubles the cost of a sweep for nothing, because a closed port
        has no banner -- and a version string is the only thing that turns
        "8080 is open" into a finding with a CVE attached.
        """
        self._gate("banner_grab", target)
        banner = self.network.read_banner(target, port)
        detail = {}
        if banner:
            service = self.network.hosts[target].services[port]
            detail = {"service": service.name, "product": service.product,
                      "version": service.version}
        return self._spend(Observation(
            "banner_grab", target, port, banner or "no banner", detail))

    def cve_lookup(self, product, version):
        """Offline knowledge-base lookup. Costs NO probe: it touches no host.

        Charging for this would be modelling the wrong thing. The budget
        represents traffic sent to the target -- what a defender sees and what
        rate limiting constrains. Consulting a local table is free, and any
        strategy is entitled to do it as often as it likes.
        """
        matches = []
        for prefix, cve, severity, summary in CVE_TABLE.get(product, ()):
            if str(version).startswith(prefix):
                matches.append({"cve": cve, "severity": severity,
                                "summary": summary, "matched_prefix": prefix})
        return matches

    def describe(self):
        """The tool schema, as an agent would be handed it."""
        return [
            {"tool": "port_scan", "args": ["target", "port"], "cost": 1,
             "returns": "open | closed | filtered | unreachable"},
            {"tool": "banner_grab", "args": ["target", "port"], "cost": 1,
             "returns": "banner string and parsed product/version, or none"},
            {"tool": "cve_lookup", "args": ["product", "version"], "cost": 0,
             "returns": "list of known issues from an offline table"},
        ]

    def transcript(self):
        return [observation.to_dict() for observation in self.observations]


class BudgetExhausted(Exception):
    """The probe budget is spent. Raised so a strategy cannot quietly overspend."""
