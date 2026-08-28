# Autonomous Recon Agent

A reconnaissance agent that plans its own scans against a **simulated network**, works within a fixed probe budget, builds an attack-surface map, and produces prioritized findings backed by the observations that led to them.

The project uses only the Python standard library. **There is no socket usage anywhere in the repository**, so it cannot reach a real host. That is enforced by the design rather than by a runtime configuration option.

Across 10 generated network estates with a 250-probe budget, the agent identified **43.1% of reachable services**, compared with 18.0% for an `nmap`-style sweep and 22.3% for random sampling. That is **2.4× the coverage of the sweep at the same cost**. It also never performs worse than the sweep at any tested budget. The full results and crossover curve are in `RESULTS.md`.

```bash
python cli.py --budget 300       # run an engagement
python cli.py --verbose          # watch the agent make decisions
python cli.py --json --show-info # machine-readable output
python cli.py --ground-truth     # show what was actually present
python test_recon.py             # 22/22 tests
python bench.py --curve          # see where the sweep overtakes
```

The CLI exits with code 2 when a critical finding remains open, which makes it usable directly in CI.

---

## Two invariants

These are the two rules the rest of the system is built around.

### 1. No probe can leave the engagement scope

Scope is the main safety control in a real security engagement. If an address is outside the agreed scope, it should never be probed, regardless of how useful the result might be.

The agent enforces this in two places:

* `ReconAgent` filters the target list against the scope **before the scan loop starts** and records every refused target. An out-of-scope target therefore never becomes a probe request.
* `ToolBelt._gate` checks the scope again inside the single function responsible for performing probes. It **raises** on a violation rather than treating it as an ordinary result.

The second check is important. It means scope is enforced at the point where a probe actually happens, rather than relying entirely on the caller to behave correctly.

Scope is **default-deny**. An address that matches neither the allow list nor the deny list is refused. Exclusions also take precedence over inclusions, so an accidental typo results in a refusal rather than an unintended scan.

### 2. Every finding must have supporting observations

A security finding without evidence is just an assertion. `_record` is the only constructor for a `Finding`, and it returns `None` when no evidence is provided.

The final report includes the relevant probe transcript beneath each finding, allowing the reader to trace the finding back to the observations that produced it.

---

## Why the network is simulated

There are two reasons.

**First, it makes the agent measurable.** Reconnaissance is a search problem. The useful question is how much of the attack surface was discovered for a given probe budget. With a real network, you generally do not know exactly what you failed to find. In the simulator, the complete estate is known, so `bench.py` has an exact denominator. It can measure something like 23.4 discovered services out of 55.5 reachable services because it knows what was actually present.

**Second, it makes the project safe to run.** A tool that accepts an arbitrary host and sends probes to it is a scanner. This project deliberately cannot do that.

The simulator models the parts of reconnaissance that affect the search strategy:

* A large portion of the address space is empty.
* Some hosts are much denser than others. In particular, one in ten is modelled as a neglected legacy host running eight services.
* Services tend to cluster around well-known ports, but are not limited to them.
* Service banners can expose versions, which can turn an open port into a specific vulnerability finding.
* Firewalled hosts return `filtered`, consuming a probe without providing useful service information.

---

## What makes it an agent rather than a for-loop

A conventional sweep does not really use what it learns. This agent does.

It has a fixed **probe budget**, and each observation changes the priority of future probes:

| Observation                           | Decision                                                                                                           |
| ------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Host answered on 3 of 4 common ports  | Treat it as dense and continue exploring it                                                                        |
| Host was silent on all 4 common ports | Treat it as probably empty and stop spending probes there                                                          |
| A port returned `filtered`            | Assume a firewall is involved and abandon that host rather than spending another 40 probes learning the same thing |
| A port is `open`                      | Grab its banner                                                                                                    |
| A port is `closed`                    | Do not spend another probe on it                                                                                   |
| A banner contains a version           | Perform the available CVE lookup                                                                                   |

The scan proceeds through five phases, and the ordering is intentional:

1. **Triage** — Probe a few common ports across every address. Breadth comes first. A depth-first strategy can spend most of the budget on the first few addresses, which is especially wasteful when a third of the estate is empty.
2. **Identify** — Grab banners from every known-open port. This is a high-value probe because it targets something already known to exist, and the version information can support a vulnerability finding.
3. **Deepen** — Explore additional ports on hosts in descending order of their observed value. Priorities are recalculated after each probe.
4. **Second look** — Use some of the remaining budget on hosts that triage initially wrote off.
5. **Exhaust** — If there is still budget left, fall back to a broader sweep rather than leaving probes unused.

---

## Three bugs worth keeping in the history

### 1. The agent kept searching while leaving known results unused

Before the **identify** phase existed, a 250-probe run found **35 open ports but only read 18 banners**.

The agent kept using probes to discover additional ports, most of which returned `closed`, while already-known open ports remained unidentified. Without a banner, an open service cannot provide the version information needed for a CVE finding.

The fix was to explicitly identify known-open services before spending more of the budget on discovery.

### 2. The strategy plateaued instead of using the remaining budget

The prioritizer initially wrote off hosts that returned nothing during triage. Once the productive hosts had been explored, the agent simply stopped.

At a budget of 800, recall reached **0.8274**. Increasing the budget to 1200 produced the same **0.8274**, while the basic sweep reached **0.9650** and overtook the agent.

An adaptive strategy should not lose to the exhaustive strategy it is trying to improve on. The **exhaust** phase fixes this: when there is remaining budget and no high-value adaptive action left, the agent falls back to scanning the remaining space.

### 3. One excluded address stopped the entire engagement

`OutOfScope` raises by design. However, when the agent received a target list containing one excluded address, that exception occurred during triage and stopped the entire run. None of the other 23 addresses were scanned.

Filtering the target list before entering the loop fixed the problem without weakening the scope gate itself.

---

## What is deliberately not implemented

The specification mentions `capture_traffic` and `ja3_fingerprint`. **Neither is implemented.**

JA3 is derived from a TLS ClientHello. Since this project does not capture real traffic, there is nothing meaningful to fingerprint. Returning a plausible-looking hash anyway would mean inventing evidence, which would undermine the evidence-based design of the rest of the system.

The CVE lookup is also intentionally small: it contains **12 hand-written entries** matched by version prefix. It is not a vulnerability database. Real tooling would query something such as NVD.

---

## Files

| File            | Contents                                                                                        |
| --------------- | ----------------------------------------------------------------------------------------------- |
| `network.py`    | Simulated network estate, exact ground truth, and `Scope`                                       |
| `tools.py`      | Tool belt, scope gate, probe counter, and CVE table                                             |
| `agent.py`      | Triage → identify → deepen → second look → exhaust, along with beliefs, findings, and reporting |
| `bench.py`      | Agent vs. sweep vs. random sampling at equal budgets, including `--curve`                       |
| `cli.py`        | `--json`, `--scope` / `--deny`, `--tools`, `--ground-truth`, and CI exit codes                  |
| `test_recon.py` | 22 tests covering the real bugs and checking the previous strategy                              |

The project uses only the Python standard library, so there is no installation step.
