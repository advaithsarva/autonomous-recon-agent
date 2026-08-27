# Results

Every number below has the command that produced it printed above it. Estates
are seeded and the simulator is deterministic, so they reproduce exactly.

Environment: Windows 11, Python 3.12.1, standard library only.

> **Read this first.** Every figure is measured against a **simulated** estate
> (`network.py`) with exact ground truth. There is no socket in this
> repository; nothing here has been run against a real network, and RESULTS §6
> lists what that means. The numbers measure a *search strategy*, which is what
> generalises — not a scanner's real-world performance.

---

## 1. Against a sweep and against random sampling

```bash
python bench.py --seeds 10 --budget 250
```

10 estates of 24 hosts, mean 55.5 reachable services, 250 probes each.

| | recall | identified | worst estate | open found | critical | high | per probe |
|---|---|---|---|---|---|---|---|
| `sweep` — every port, every host (`nmap -sV`) | 0.1796 | 10.30 | 0.0541 | 10.30 | 2.30 | 3.50 | 0.0412 |
| `random` — uniform (host, port) sampling | 0.2227 | 12.30 | 0.1607 | 12.30 | 4.30 | 5.70 | 0.0492 |
| **`agent`** | **0.4310** | **23.40** | **0.3051** | 23.50 | **4.90** | **7.60** | **0.0936** |

**2.4× the sweep and 1.9× random sampling at the same probe cost.**

The `random` column is the one that makes this meaningful. Most of the sweep's
disadvantage is simply that it goes depth-first and never reaches the far half
of the address space — and random sampling fixes exactly that, for free, with
no reasoning at all. The agent still beats it by 1.9×, so the phase ordering is
doing work beyond "spread the probes around".

`worst estate` is there because a mean hides a strategy that occasionally
collapses. The sweep's worst run identified **5.4%** of the estate; the agent's
worst identified 30.5%.

---

## 2. Where the sweep overtakes — the honest version

A strategy that beats a sweep at one budget and is never tested at another is
not a result. So:

```bash
python bench.py --curve --seeds 8
```

| probe budget | sweep | random | **agent** | winner |
|---|---|---|---|---|
| 100 | 0.0694 | 0.0827 | **0.1567** | agent |
| 200 | 0.1258 | 0.1893 | **0.3816** | agent |
| 300 | 0.2340 | 0.2867 | **0.5065** | agent |
| 400 | 0.3568 | 0.3849 | **0.6079** | agent |
| 600 | 0.5638 | 0.5614 | **0.7984** | agent |
| 800 | 0.6952 | 0.7131 | **0.9188** | agent |
| 1200 | 0.9650 | 0.9650 | 0.9650 | tie (saturated) |

**The agent's advantage is entirely at constrained budgets, and it converges to
the sweep when probes are free.** That is the correct shape and the honest way
to state the claim: this is not a better scanner, it is a better *allocation of
a scanning budget*. At 1200 probes every strategy has enumerated everything
reachable and all three sit at 0.9650 — the remaining 3.5% is services on ports
outside the 44-entry list, which no strategy here tries.

The table reports a tie as a tie. An earlier version printed whichever
strategy `max()` happened to return first, which invented a winner at
saturation.

---

## 3. The bug that made the agent plateau

Before the *exhaust* phase existed, that curve ended differently:

| budget | sweep | agent (pre-fix) |
|---|---|---|
| 600 | 0.5638 | 0.7835 |
| 800 | 0.6952 | **0.8274** |
| 1200 | **0.9650** | **0.8274** |

**The same 0.8274 at 800 and at 1200.** The agent had stopped early. Its
prioritiser writes off hosts that answered nothing during triage, so once the
productive hosts were fully enumerated there was nothing left it considered
worth probing — and it sat on an unspent budget while a dumb sweep overtook it.

The fix is a phase that runs last and does the boring thing: sweep whatever is
untried, in order. **An adaptive strategy must never lose to the exhaustive one
it approximates**, and protecting a heuristic at the cost of unspent budget is
exactly that failure.

Pinned by `the agent never loses to a sweep at a LARGE budget`, which asserts
`agent >= sweep` at a budget of 1400 across three estates.

---

## 4. The bug that left winnings uncashed

```bash
python test_recon.py    # "open ports found are open ports identified"
```

Before the *identify* phase, a 250-probe run ended with:

```
open ports found        35
services identified     18
```

The agent kept spending probes on new port scans — which mostly return
"closed" — while known-open ports sat unidentified. **An unidentified open port
cannot carry a CVE**, so those 17 ports contributed nothing to the report.

A banner grab on a known-open port is the highest-value probe available: it is
*certain* to return something, and a version string is what turns "8080 is
open" into a finding with a severity. A port scan on an untried port is a
gamble.

After the fix, at every budget tested, **open ports found == services
identified**:

| budget | identified / reachable | critical | high | risk score |
|---|---|---|---|---|
| 150 | 21 / 61 | 2 | 5 | 45 |
| 250 | 30 / 61 | 6 | 9 | 105 |
| 400 | 44 / 61 | 8 | 20 | 180 |

---

## 5. Scope, and the third bug

```bash
python cli.py --target 8.8.8.8
```

```
refusing 8.8.8.8: 8.8.8.8 is outside the engagement scope (10.4.*)
no targets remain inside the engagement scope
```

Scope is enforced in two places and is **default-deny**. Five tests cover it,
including `scope is default-deny, not default-allow` — an empty or mistyped
allow list must refuse everything rather than permit the internet.

**The third bug was in that enforcement.** `OutOfScope` raises rather than
returning, which is right: a scope violation is not a normal outcome. But an
agent handed a target list containing **one** excluded address hit it during
triage and unwound the entire engagement, scanning none of the other
twenty-three hosts.

The fix is defence in depth rather than a weaker gate: `ReconAgent` filters its
targets against scope before the loop starts and records each refusal, so it
never *constructs* an out-of-scope call — and the gate stays exactly as it was,
which is what makes that a guarantee rather than an intention.

`INVARIANT: no probe ever touches an address outside scope` walks the entire
transcript after a full run and asserts every probed address is in scope.

---

## 6. Tests

```bash
python test_recon.py
```

```
22/22 passed

against the pre-fix strategy:
  pre-fix ReconAgent.run    2/2 of its tests fail
```

`verify_suite_is_not_decorative()` re-installs the pre-fix loop (no identify
pass, no exhaust fallback) and both tests written against it fail, as they must.

Three tests are there specifically to stop the benchmark flattering the agent:

- `the agent beats random sampling` requires wins on **7 of 8** estates, not a
  better mean — because a mean can be carried by one lucky estate.
- `a filtered host is abandoned, not probed 44 times` asserts a firewalled host
  costs **≤ 3 probes**.
- `a banner grab is never spent on a closed port` walks the transcript and
  checks every grab was preceded by an `open` result on that exact port.

---

## 7. What has NOT been verified

Stated plainly, because everything above is measured and this is not.

- **Nothing has been run against a real network, and it cannot be.** There is
  no socket in this repository and no flag that creates one. `SimulatedNetwork`
  is a dict of dicts.
- **`capture_traffic` and `ja3_fingerprint` are not implemented.** The spec
  lists both. JA3 is a hash over a TLS ClientHello's cipher suites and
  extensions; with no real captured traffic there is nothing to hash, and
  emitting a plausible-looking hex string would be inventing evidence in a tool
  whose entire output is evidence.
- **The CVE table is 12 hand-written entries** matched by version prefix. It is
  a demonstration of the lookup step, not a vulnerability database — real
  tooling queries NVD, and prefix matching would produce false positives on any
  real version scheme with backported patches.
- **The severity model is a fixed table**, not CVSS. `risk_score` is a weighted
  count (critical=10, high=5, medium=2) and is useful only for comparing two
  runs against the same estate.
- **The simulator's parameters are chosen, not measured.** A 12% firewall rate,
  a third of the address space empty, and this particular archetype mix are
  plausible rather than sampled from real estates. The *shape* of the search
  problem is what generalises; the specific recall numbers do not.
- **Service detection is a banner read.** Real fingerprinting handles services
  that lie, services behind load balancers, and TLS-wrapped protocols that
  return nothing to a plaintext probe.
