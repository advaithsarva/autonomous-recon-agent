# Autonomous Recon Agent

A reconnaissance agent that plans its own scans against a **simulated** network
under a probe budget, builds an attack-surface map, and produces prioritised
findings that each carry the observations behind them.

Standard library only. **There is no socket anywhere in this repository** — it
cannot reach a real host, by construction rather than by configuration.

**Across 10 generated estates at a 250-probe budget: 43.1% of reachable
services identified, against 18.0% for an `nmap`-style sweep and 22.3% for
random sampling — 2.4× the sweep at the same cost.** And it never loses to the
sweep at any budget. Full numbers and the crossover curve in
[RESULTS.md](RESULTS.md).

```bash
python cli.py --budget 300              # run an engagement
python cli.py --verbose                 # watch it decide
python cli.py --json --show-info        # the machine interface
python cli.py --ground-truth            # what was actually there
python test_recon.py                    # 22/22
python bench.py --curve                 # where the sweep overtakes
```

Exit code 2 when a critical finding is open, so it drops into CI unwrapped.

---

## Two invariants, and both are the point

> **1. No probe ever touches an address outside the engagement scope.**

Scope is the control that matters in real security work. An engagement has a
signed scope document, and probing outside it is a crime and a career
regardless of intent — "the tool wandered off the subnet" has never been a
defence. So it is enforced twice:

- `ReconAgent` filters its target list against scope **before the loop starts**
  and records each refusal, so it never constructs an out-of-scope call.
- `ToolBelt._gate` checks again inside the single function where any probe
  happens, and **raises** rather than returning — a scope violation is not a
  normal outcome. That backstop is what makes the first point a guarantee
  instead of an intention.

Scope is **default-deny**: an address matching neither the allow list nor the
deny list is refused, so a typo produces a refusal rather than a scan of
someone else's network. Exclusions beat inclusions.

> **2. Every finding carries the observations that produced it.**

A finding with no evidence is an assertion, and an assertion in a security
report is worse than nothing because someone acts on it. `_record` is the only
constructor for a `Finding` and it returns `None` if handed no evidence. The
report prints the probe transcript under each finding so a reader can check the
claim rather than trust it.

---

## Why the network is simulated

Two reasons, and the second decided it.

**It has to be measurable.** Recon is a search problem, and the only question
worth asking is *"how much of the attack surface did you find, and what did it
cost?"* You cannot answer that against a real network, because you never learn
what you missed. Here the estate is generated, so the denominator is exact:
`bench.py` can say 23.4 of 55.5 reachable services because it knows there were
55.5.

**It has to be safe to run.** A tool that scans whatever string it is handed is
a scanner, and there is no flag here that produces one.

What *is* modelled is what the search depends on: hosts differ enormously in
density (a third of the address space is empty, one box in ten is a neglected
legacy host running eight services), services cluster on well-known ports but
not exclusively, a banner carries the version that turns "8080 is open" into a
CVE, and firewalled hosts return `filtered` — costing a probe and yielding
nothing.

---

## What makes it an agent and not a for-loop

A sweep ignores everything it learns. This spends a **budget**, and every
observation changes what the next probe should be:

| observation | decision |
|---|---|
| host answered 3 of 4 common ports | dense — keep going there |
| host silent on 4 common ports | probably empty — stop paying for it |
| a port returned `filtered` | a firewall. **Abandon the host entirely** — do not spend 40 probes learning the same thing 40 more times |
| a port is `open` | worth a banner grab. A closed one never is |
| a banner carries a version | worth a free CVE lookup |

The phases, in order, and the order is the design:

1. **Triage** — a few common ports across *every* address. Breadth before
   depth: depth-first spends the whole budget on the first few addresses, and
   on an estate that is a third empty, most of that is spent proving nothing is
   there.
2. **Identify** — read banners on every known-open port. The highest-value
   probe available: certain to return something, and a version is what carries
   a severity.
3. **Deepen** — more ports on hosts in descending order of what they have
   already paid out, re-sorted after every probe.
4. **Second look** — leftover budget on hosts triage wrote off.
5. **Exhaust** — if budget still remains, stop being clever and sweep the rest.

---

## Three bugs worth keeping

**1. It bought lottery tickets while holding uncashed winnings.** Before the
*identify* phase existed, a 250-probe run finished having found **35 open ports
and read 18 banners**. It kept spending probes on new port scans — which mostly
return "closed" — while known-open ports sat unidentified, and an unidentified
port cannot carry a CVE.

**2. It plateaued rather than spending its budget.** The prioritiser writes off
hosts that answered nothing in triage, so once the productive hosts were
enumerated it simply stopped: recall **0.8274 at a budget of 800 and the same
0.8274 at 1200**, while a dumb sweep reached 0.9650 and overtook it. **An
adaptive strategy must never lose to the exhaustive one it approximates.** The
fix is the *exhaust* phase — when there is budget left and nothing clever to
spend it on, the correct move is to stop being clever.

**3. One excluded address aborted the whole engagement.** `OutOfScope` raises,
by design. But an agent handed a target list containing a single excluded
address hit it during triage and unwound, scanning none of the other
twenty-three. Filtering targets up front fixed it without weakening the gate.

---

## What is deliberately not implemented

The spec lists `capture_traffic` and `ja3_fingerprint`. **Neither exists.** JA3
is a hash over a TLS ClientHello's cipher suites and extensions; with no real
captured traffic there is nothing to hash, and returning a plausible-looking
hex string would be *inventing evidence* — which, in a tool whose entire output
is evidence, is the one unforgivable thing.

The CVE table is **12 hand-written entries** matched by version prefix, not a
vulnerability database. Real tooling queries NVD.

---

## Files

| file | what is in it |
|---|---|
| `network.py` | the simulated estate with exact ground truth, and `Scope` |
| `tools.py` | the tool belt, the scope gate, the probe counter, the CVE table |
| `agent.py` | triage → identify → deepen → second look → exhaust, beliefs, findings, report |
| `bench.py` | agent vs sweep vs random at equal budget, plus `--curve` |
| `cli.py` | `--json`, `--scope`/`--deny`, `--tools`, `--ground-truth`, CI exit codes |
| `test_recon.py` | 22 tests, one per real bug, and a check that they fail on the old strategy |

Standard library only — no install step.
