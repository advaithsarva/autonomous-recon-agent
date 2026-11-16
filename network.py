"""A simulated network with known ground truth, and the engagement scope.

WHY THE NETWORK IS SIMULATED
----------------------------
Two reasons, and the second is the one that decided it.

**It has to be measurable.** Recon is a search problem: the question worth
answering is "how much of the attack surface did you find, and how many probes
did it cost?" -- and you cannot answer that against a real network, because you
never know what you missed. Here the estate is generated, so the denominator is
exact. `bench.py` can say the agent found 41 of 43 services because it knows
there were 43.

**It has to be safe to run.** A recon tool that points at whatever string you
hand it is a scanner, and a scanner pointed at infrastructure you do not own is
a crime in most jurisdictions. `SimulatedNetwork` cannot reach anything --
there is no socket anywhere in this repository. `tools.py` additionally
enforces an engagement scope, because that is the actual professional control:
a real engagement has a signed scope document, and probing outside it ends
careers regardless of intent.

WHAT IS MODELLED, AND WHAT IS NOT
---------------------------------
Modelled, because the search problem depends on it:

    hosts differ enormously in density -- a jump box runs three services, a
      neglected legacy box runs ten, and most of the address space is empty
    services cluster on well-known ports, but not exclusively
    a banner carries a version, and the version is what turns "port 8080 is
      open" into a finding
    firewalled hosts time out rather than refusing: same probe cost, no
      information, which is what makes a naive sweep expensive

Not modelled: packet-level behaviour, OS fingerprinting from TCP quirks, real
TLS handshakes, IDS evasion. The spec's `ja3_fingerprint` tool would need real
captured traffic; RESULTS.md says it is not implemented rather than returning
a fabricated hash.
"""

import ipaddress
import random
from dataclasses import dataclass, field

# Ports a scanner tries first, in order. Real scanners carry a list like this
# (nmap's `--top-ports`) because service placement is heavily skewed -- and
# that skew is exactly what an adaptive strategy exploits.
TOP_PORTS = (80, 443, 22, 21, 25, 3389, 110, 445, 139, 143, 53, 135, 3306,
             8080, 111, 995, 993, 5900, 587, 8888, 8443, 5432, 6379, 27017,
             9200, 11211, 2375, 5984, 1521, 161, 389, 636, 873, 2049, 5601,
             8081, 9000, 9090, 1099, 4444, 5000, 7001, 8009, 8161)

# name -> (usual ports, banner template, (product, version) pairs seen live)
SERVICES = {
    "http": ((80, 8080, 81, 8888, 8081, 9000), "{product}/{version}",
             [("nginx", "1.24.0"), ("nginx", "1.14.2"), ("Apache", "2.4.58"),
              ("Apache", "2.4.29"), ("lighttpd", "1.4.55")]),
    "https": ((443, 8443), "{product}/{version}",
              [("nginx", "1.24.0"), ("Apache", "2.4.29")]),
    "ssh": ((22,), "SSH-2.0-{product}_{version}",
            [("OpenSSH", "9.6p1"), ("OpenSSH", "7.4"), ("OpenSSH", "6.6.1p1")]),
    "ftp": ((21,), "220 {product} {version} ready",
            [("vsftpd", "3.0.5"), ("vsftpd", "2.3.4"), ("ProFTPD", "1.3.5")]),
    "smtp": ((25, 587), "220 {product} {version}",
             [("Postfix", "3.8.1"), ("Exim", "4.87")]),
    "mysql": ((3306,), "{version}-{product}",
              [("MySQL", "8.0.36"), ("MySQL", "5.5.62")]),
    "postgres": ((5432,), "{product} {version}",
                 [("PostgreSQL", "16.2"), ("PostgreSQL", "9.6.24")]),
    "redis": ((6379,), "{product} {version}",
              [("Redis", "7.2.4"), ("Redis", "4.0.9")]),
    "mongodb": ((27017,), "{product} {version}",
                [("MongoDB", "7.0.5"), ("MongoDB", "3.4.10")]),
    "elasticsearch": ((9200,), "{product} {version}",
                      [("Elasticsearch", "8.12.0"), ("Elasticsearch", "1.7.6")]),
    "smb": ((445, 139), "{product} {version}",
            [("Samba", "4.19.4"), ("Samba", "3.6.25")]),
    "rdp": ((3389,), "{product} {version}", [("Terminal Services", "10.0")]),
    "docker": ((2375,), "{product}/{version}",
               [("Docker", "24.0.7"), ("Docker", "17.06.0")]),
    "memcached": ((11211,), "{product} {version}",
                  [("memcached", "1.6.22"), ("memcached", "1.4.25")]),
    "vnc": ((5900,), "RFB {version}", [("VNC", "003.008")]),
}

# Host archetypes: (label, how many services, which services it draws from).
# The spread is the point -- half the estate is empty and one box in ten is a
# neglected legacy host running everything.
ARCHETYPES = [
    ("empty", 0, ()),
    ("empty", 0, ()),
    ("empty", 0, ()),
    ("workstation", 1, ("http", "smb", "rdp")),
    ("jump-box", 2, ("ssh", "http")),
    ("web-server", 3, ("http", "https", "ssh")),
    ("app-server", 4, ("http", "https", "ssh", "redis", "postgres")),
    ("data-store", 3, ("mysql", "postgres", "mongodb", "elasticsearch", "ssh")),
    ("legacy", 8, tuple(SERVICES)),
    ("build-host", 5, ("ssh", "http", "docker", "memcached", "postgres")),
]


@dataclass(frozen=True)
class Service:
    host: str
    port: int
    name: str
    product: str
    version: str
    banner: str


@dataclass
class Host:
    address: str
    archetype: str
    services: dict = field(default_factory=dict)   # port -> Service
    firewalled: bool = False                       # times out instead of refusing


class Scope:
    """The engagement boundary. Everything in `tools.py` checks against this.

    A scope is a list of CIDR-ish prefixes plus explicit exclusions, because
    that is how a real engagement is written: "10.4.0.0/16, except the
    domain controllers". The exclusion list wins over the inclusion list, and
    an address matching neither is out of scope -- default deny, so a typo in
    a target produces a refusal rather than a scan of somebody else's network.
    """

    def __init__(self, allow=("10.4.",), deny=()):
        self.allow = tuple(allow)
        self.deny = tuple(deny)
        self._allow = tuple(self._network(entry) for entry in self.allow)
        self._deny = tuple(self._network(entry) for entry in self.deny)

    @staticmethod
    def _network(entry):
        """Parse a scope entry as a network. Accepts CIDR ("10.4.0.0/16"), a
        single address, or the legacy dotted prefix ("10.4." means 10.4.0.0/16).
        Anything else raises ValueError, so a typo fails at construction."""
        text = str(entry).strip()
        if "/" not in text and text.endswith("."):
            octets = [o for o in text.split(".") if o != ""]
            if not 1 <= len(octets) <= 3:
                raise ValueError(f"bad scope prefix: {entry!r}")
            padded = octets + ["0"] * (4 - len(octets))
            text = ".".join(padded) + f"/{8 * len(octets)}"
        return ipaddress.ip_network(text, strict=False)

    @staticmethod
    def _address(target):
        """Parse a target as an IP address; hostnames and junk are None, so they
        are out of scope (default deny) rather than matched by string prefix."""
        try:
            return ipaddress.ip_address(str(target).strip())
        except ValueError:
            return None

    def _hit(self, networks, address):
        return any(address.version == n.version and address in n for n in networks)

    def contains(self, address):
        ip = self._address(address)
        if ip is None:
            return False
        if self._hit(self._deny, ip):
            return False
        return self._hit(self._allow, ip)

    def reason(self, address):
        text = str(address)
        ip = self._address(text)
        if ip is None:
            return f"{text!r} is not an IP address; only IP targets can be in scope"
        if self._hit(self._deny, ip):
            return f"{text} is explicitly excluded from the engagement ({', '.join(self.deny)})"
        if not self.contains(text):
            return (f"{text} is outside the engagement scope "
                    f"({', '.join(self.allow)})")
        return None

    def to_dict(self):
        return {"allow": list(self.allow), "deny": list(self.deny)}


class SimulatedNetwork:
    """An estate with exact ground truth. Reaches nothing; there is no socket.

    `describe()` is the oracle used only by `bench.py` and the tests to compute
    denominators. The agent never calls it -- if it could, the search problem
    would not exist.
    """

    def __init__(self, seed=42, hosts=24, base="10.4.1."):
        rng = random.Random(seed)
        self.seed = seed
        self.base = base
        self.hosts = {}

        for octet in range(1, hosts + 1):
            address = f"{base}{octet}"
            label, count, pool = rng.choice(ARCHETYPES)
            host = Host(address=address, archetype=label,
                        firewalled=(label != "empty" and rng.random() < 0.12))
            chosen = rng.sample(pool, min(count, len(pool))) if pool else []
            for name in chosen:
                ports, template, versions = SERVICES[name]
                port = rng.choice(ports)
                if port in host.services:
                    continue
                product, version = rng.choice(versions)
                host.services[port] = Service(
                    host=address, port=port, name=name, product=product,
                    version=version,
                    banner=template.format(product=product, version=version))
            self.hosts[address] = host

    # -- the only two operations a probe can perform ---------------------

    def probe_port(self, address, port):
        """`open` / `closed` / `filtered`. One probe's worth of information.

        A firewalled host returns `filtered` for everything, which costs the
        probe and tells you nothing about what is behind it. That asymmetry is
        why an exhaustive sweep is expensive: most of its budget goes into
        empty and filtered address space.
        """
        host = self.hosts.get(address)
        if host is None:
            return "unreachable"
        if host.firewalled:
            return "filtered"
        return "open" if port in host.services else "closed"

    def read_banner(self, address, port):
        host = self.hosts.get(address)
        if host is None or host.firewalled:
            return None
        service = host.services.get(port)
        return service.banner if service else None

    # -- ground truth, for scoring only ----------------------------------

    def describe(self):
        """Every service that exists. Used by bench.py and tests, never by the agent."""
        return [service for host in self.hosts.values()
                for service in host.services.values()]

    def reachable_services(self):
        """Services an *ideal* scanner could find. Excludes firewalled hosts.

        This is the denominator that matters. Scoring against `describe()`
        would penalise every strategy equally for services behind a firewall
        that no amount of probing reveals -- which measures the simulator's
        firewall rate rather than the search strategy.
        """
        return [service for host in self.hosts.values()
                if not host.firewalled
                for service in host.services.values()]

    def address_space(self, size=None):
        """The addresses a scanner would sweep, including ones with no host."""
        size = size or len(self.hosts)
        return [f"{self.base}{i}" for i in range(1, size + 1)]
