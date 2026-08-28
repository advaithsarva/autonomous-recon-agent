# Results

Every number below is tied to the command that produced it. The estates are seeded and the simulator is deterministic, so the results can be reproduced exactly.

**Environment:** Windows 11, Python 3.12.1, standard library only.

> **Read this first.** All of the results below come from a **simulated estate** (`network.py`) with exact ground truth. There is no socket in this repository, so nothing has been run against a real network. RESULTS §6 explains the implications of that. The numbers measure the **search strategy**, which is the part intended to generalize, rather than real-world scanner performance.

---

## 1. Against a sweep and random sampling

```bash
python bench.py --seeds 10 --budget 250
```

The benchmark uses 10 estates with 24 hosts each. On average, each estate contains 55.5 reachable services, with 250 probes available to each strategy.

|                                               |     Recall | Identified | Worst estate | Open found | Critical |     High |  Per probe |
| --------------------------------------------- | ---------: | ---------: | -----------: | ---------: | -------: | -------: | ---------: |
| `sweep` — every port, every host (`nmap -sV`) |     0.1796 |      10.30 |       0.0541 |      10.30 |     2.30 |     3.50 |     0.0412 |
| `random` — uniform (host, port) sampling      |     0.2227 |      12.30 |       0.1607 |      12.30 |     4.30 |     5.70 |     0.0492 |
| **`agent`**                                   | **0.4310** |  **23.40** |   **0.3051** |      23.50 | **4.90** | **7.60** | **0.0936** |

At the same probe budget, the agent achieves **2.4× the recall of the sweep and 1.9× that of random sampling**.

The random baseline is useful here because it rules out a simple explanation for the result. Much of the sweep's weakness comes from its depth-first ordering: it can spend most of the budget on the first part of the address space and never reach the rest. Random sampling avoids that without any reasoning at all. The agent still performs substantially better, which suggests that the phase ordering is contributing beyond simply spreading probes across the estate.

The `worst estate` column is included because averages can hide a strategy that occasionally performs badly. The sweep's worst run found just **5.4%** of the reachable services, while the agent's worst run found **30.5%**.

---

## 2. Where the sweep catches up

Beating a sweep at one budget does not tell the whole story, so the benchmark also measures performance across different budgets:

```bash
python bench.py --curve --seeds 8
```

| Probe budget |  Sweep | Random |  **Agent** | Winner          |
| -----------: | -----: | -----: | ---------: | --------------- |
|          100 | 0.0694 | 0.0827 | **0.1567** | agent           |
|          200 | 0.1258 | 0.1893 | **0.3816** | agent           |
|          300 | 0.2340 | 0.2867 | **0.5065** | agent           |
|          400 | 0.3568 | 0.3849 | **0.6079** | agent           |
|          600 | 0.5638 | 0.5614 | **0.7984** | agent           |
|          800 | 0.6952 | 0.7131 | **0.9188** | agent           |
|         1200 | 0.9650 | 0.9650 |     0.9650 | tie (saturated) |

The agent's advantage appears when probes are limited. As the budget grows, the gap disappears because there is eventually enough budget for every strategy to find everything it can.

At 1,200 probes, all three strategies reach **0.9650 recall**. The remaining 3.5% consists of services running on ports outside the 44-port list used by the simulator, so none of these strategies attempts to find them.

That is the useful way to frame the result: **this is not a claim that the agent is a better scanner. It is a claim that it allocates a limited scanning budget more effectively.**

The benchmark reports a tie as a tie. An earlier version used whichever strategy `max()` returned first, which incorrectly produced a winner once all three strategies had saturated.

---

## 3. The bug that caused the agent to plateau

Before the **exhaust** phase was added, the curve looked different:

| Budget |      Sweep | Agent (pre-fix) |
| -----: | ---------: | --------------: |
|    600 |     0.5638 |          0.7835 |
|    800 |     0.6952 |      **0.8274** |
|   1200 | **0.9650** |      **0.8274** |

The agent achieved **0.8274 recall at both 800 and 1,200 probes**. It had simply stopped using the remaining budget.

The prioritizer initially wrote off hosts that produced no responses during triage. Once the productive hosts had been fully explored, there were no remaining targets that the heuristic considered worth probing. The agent stopped while the sweep continued and eventually passed it.

The fix was to add a final phase that does the straightforward thing: sweep whatever remains untried.

**An adaptive strategy should not lose to the exhaustive strategy it is intended to improve upon simply because it runs out of ideas.** When there is still budget available, using it is better than leaving it unused.

This behavior is also pinned by the `the agent never loses to a sweep at a LARGE budget` test, which requires `agent >= sweep` at a budget of 1,400 across three estates.

---

## 4. The bug that left known results unused

```bash
python test_recon.py  # "open ports found are open ports identified"
```

Before the **identify** phase was added, a 250-probe run ended with:

```text
open ports found        35
services identified     18
```

The agent was continuing to spend probes discovering new ports, most of which returned `closed`, while ports it already knew were open had not been identified.

An unidentified open port cannot provide a CVE finding, so those 17 ports contributed nothing to the report.

A banner grab on a known-open port is a much more valuable probe: it is expected to return information, and the version string can turn a result such as “8080 is open” into a finding with a severity. Probing an untested port is still a gamble.

After the fix, every tested budget satisfies:

**open ports found = services identified**

| Budget | Identified / reachable | Critical | High | Risk score |
| -----: | ---------------------: | -------: | ---: | ---------: |
|    150 |                21 / 61 |        2 |    5 |         45 |
|    250 |                30 / 61 |        6 |    9 |        105 |
|    400 |                44 / 61 |        8 |   20 |        180 |

---

## 5. Scope, and the third bug

```bash
python cli.py --target 8.8.8.8
```

```text
refusing 8.8.8.8: 8.8.8.8 is outside the engagement scope (10.4.*)
no targets remain inside the engagement scope
```

Scope is enforced in two places and uses **default-deny** behavior. Five tests cover scope handling, including `scope is default-deny, not default-allow`. An empty or incorrectly specified allow list therefore refuses everything rather than accidentally permitting the wider network.

The third bug was in how that protection interacted with the target list.

`OutOfScope` raises instead of returning a normal result, which is intentional: a scope violation should stop that operation. The problem was that an agent given a list containing **one** excluded address could encounter it during triage and unwind the entire engagement, leaving the other 23 hosts untouched.

The fix was to filter the targets before the scan loop begins and record each refusal. `ReconAgent` now removes out-of-scope targets before it can construct a probe for them, while the gate itself remains unchanged.

That gives the system two layers of protection: the agent avoids constructing an invalid probe in the first place, and the gate remains the final backstop.

The `INVARIANT: no probe ever touches an address outside scope` test walks the complete transcript after a run and verifies that every address actually probed was within the engagement scope.

---

## 6. Tests

```bash
python test_recon.py
```

```text
22/22 passed

against the pre-fix strategy:
  pre-fix ReconAgent.run    2/2 of its tests fail
```

`verify_suite_is_not_decorative()` reinstalls the pre-fix loop, without the identify pass or exhaust fallback, and verifies that both tests written to catch those problems actually fail.

Three tests specifically prevent the benchmark from flattering the agent:

* `the agent beats random sampling` requires the agent to win on **7 of 8 estates**, rather than merely having a better average. A mean can be skewed by one unusually favorable estate.
* `a filtered host is abandoned, not probed 44 times` verifies that a firewalled host costs **no more than 3 probes**.
* `a banner grab is never spent on a closed port` walks the probe transcript and checks that every banner grab was preceded by an `open` result for that same port.

---

## 7. What has not been verified

The following points are intentionally separated from the measured results.

* **Nothing has been run against a real network, and the repository cannot do so.** There is no socket implementation and no command-line flag that enables one. `SimulatedNetwork` is a set of in-memory dictionaries.

* **`capture_traffic` and `ja3_fingerprint` are not implemented.** The specification lists both, but JA3 requires a TLS ClientHello and its associated handshake information. Since this project captures no real traffic, there is nothing meaningful to hash. Producing a plausible-looking value would amount to inventing evidence.

* **The CVE table contains 12 hand-written entries matched by version prefix.** It demonstrates the lookup stage; it is not a vulnerability database. Real tooling would query a source such as NVD, and simple prefix matching would not account for backported patches or other versioning complications.

* **The severity model is a fixed table rather than CVSS.** `risk_score` is calculated from weighted counts: critical = 10, high = 5, and medium = 2. It is useful for comparing runs against the same simulated estate, but it should not be interpreted as a CVSS score.

* **The simulator's parameters are chosen rather than measured from real networks.** The 12% firewall rate, one-third empty address space, and selected host archetypes are plausible assumptions, not observations from production environments. The intended generalization is the shape of the search problem, not these specific recall values.

* **Service detection is based on banner reads.** Real service fingerprinting has to handle misleading banners, load balancers, TLS-wrapped protocols, and services that do not respond meaningfully to a plaintext probe.
