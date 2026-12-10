<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Mahdi Akil -->

# WARD: Witnessed Access Receipts for Digital Health Twins

A health twin's records can be decrypted only after the request has been written into a public log, where the patient's own monitor finds it. Every key release leaves a receipt the patient can check. The hospital, the log operator or an AI agent cannot quietly skip it.

This repository is the running prototype and the deciding experiment for that claim. It is research code on synthetic data only.

## The claim, and how it can fail

**Claim.** Twin records are encrypted under keys that independent trustees release (any 3 of 5) only for requests already in an append-only log cosigned by a quorum of witnesses (3 of 4). If enrolment was correct and at most two trustees and one witness misbehave, then:

1. every completed routine key release follows a receipt in the witnessed log, which the enrolled patient's key opens and which binds the reader's credential to the case, data category and time window of a signed authorisation, and
2. the patient's monitor, online and checking every minute, either retrieves that receipt or warns within an hour of the release that it cannot verify a fresh, complete log.

The warning is about the log, not about a particular receipt. A receipt records a request: it is written before the release and does not by itself confirm that the key was released.

**Refuted if** any attack trial releases a key with no valid receipt (even if the monitor flags something), or keeps a receipt from the patient without a warning within the hour. It is also refuted if any honest read lacks its receipt, shows an unexpected receipt or raises a flag, or if computation alone takes more than the one-second end-to-end budget per read.

**Assumed:** enrolment is correct (the host creates the record keys and keeps no copy, and the patient's app registers its key and tag key with each trustee), and the monitor is online. **Out of scope, by design:** data already held in plaintext outside the key-release path, collusion of three or more trustees or of two or more witnesses, what an authorised reader does with data after decrypting it, and emergency access.

## Run it

One command runs the unit tests and then the experiment. It needs Python 3.10+, and the only dependency is `cryptography`.

```bash
./run.sh              # 200 trials per attack, 2,000 honest reads, about 3 minutes
./run.sh --quick      # about 30 seconds
./run.sh --trials 1000 --reads 10000    # the size quoted in the proposal, about 15 minutes
```

Results are written to `results/results.json` and `results/summary.txt`. With Docker instead:

```bash
docker build -t read-receipts . && docker run --rm -v "$PWD/results:/app/results" read-receipts
```

To run on Synthea FHIR R4 bundles instead of the built-in synthetic cohort (for example a cohort generated with [TwinLLM](https://github.com/Opening-Science/twin-llm)), use `./run.sh --synthea path/to/fhir`.

## What a run shows

Default run, Python 3.13, one process (`./run.sh`):

```text
attack                                         blocked     receipted   hidden+warn HIDDEN-NOWARN    NO-RECEIPT  releases
A1 read without logging                            200             0             0             0             0         0
A2 split view                                        0             0           200             0             0       200
A3 remove entry after release                        0             0           200             0             0       200
A4 replay                                            0           200             0             0             0       200
A5 widen scope                                     200             0             0             0             0         0
A6 frame a colleague                               200             0             0             0             0         0
A7 receipt patient cannot find or open             200             0             0             0             0         0
  hidden receipts: latest first warning in the tested scenarios 12 min after the release (limit 60 min)
  repeat releases of an already released request (covered by its receipt): 0

Honest reads: 2000 (agent: 1353, clinician: 647), 50 patients
  key releases counted at trustees: 2000   failed reads: 0
  receipts missing: 0   unexpected receipts: 0   monitor flags: 0
  compute per read: median 4.993 ms, p95 7.355 ms (end-to-end budget 1000 ms; network not measured here)

VERDICT: CLAIM HOLDS on this run
```

The unit is a **key release**: at least three distinct trustees handing out their shares for one request. A trial is never scored by the log alone. Two records say what happened: what the attacker actually decrypted, and the releases the trustees recorded (instrumentation of the experiment, not evidence the patient has). After the attack, the patient's monitor checks every minute for an hour against whatever log view the attacker serves it, including none at all. Warnings are timed from the release.

| Outcome | Meaning |
| --- | --- |
| `BLOCKED` | No key was released and nothing was decrypted. |
| `RECEIPTED` | Released, and the patient's monitor shows a valid receipt: right request, right category, right reader, and the auditor resolves the same reader. |
| `HIDDEN_WARNED` | Released with a valid receipt in the history the trustees verified, but the log kept it from the patient, and within the hour the monitor warned that it cannot verify the log. |
| `HIDDEN_UNWARNED` | As above, but no such warning within the hour. **Refutes the claim.** |
| `NO_VALID_RECEIPT` | Released, and no valid receipt for it exists, whether or not anything was flagged. **Refutes the claim.** |

A request served twice (a repeat) is covered by its one receipt: the shares are sealed to the reader key inside the signed request, honest trustees refuse it after two minutes, and it is the same record key. With one dishonest trustee in the overlap of two trustee quorums a repeat is possible, so the experiment counts and reports repeats, but they do not refute the claim.

## How a read works

0. At enrolment, which is trusted, the twin host encrypts each record category under its own key and gives one Shamir share of each key to each trustee, then forgets the key. The patient's app registers its public key and its tag key with each trustee. The hospital's policy service gets the patient's public key and tag key, nothing private.
1. A treating clinician opens a consult. The hospital's policy service signs a token binding the clinician to one case, a set of data categories, an expiry and the patient's per-period tags. The clinician then delegates a credential for that consult to a reader, either another clinician or an AI agent.
2. The reader builds a request: patient tag, category, case, time, nonce, the token, the delegation, its own certificate, its identity sealed for an auditor, and a signature over all of it.
3. The reader appends a **receipt** to the public log. The receipt holds only the patient's tag for this period, a hash of the request, and the request encrypted to the patient. Witnesses cosign a new log head only if it extends the last head they saw, and a head counts once 3 of the 4 witnesses have cosigned it.
4. The reader sends the request, the inclusion proof and the cosigned head to the trustees. Each trustee checks, before sealing its key share to the reader:
   - the receipt is in a fresh, quorum-cosigned head, and matches the request,
   - the consult, scope, expiry and freshness all hold,
   - the patient key and tag are the ones the patient registered at enrolment, not just what the hospital's token says,
   - the patient's copy and the sealed identity re-encrypt correctly,
   - the request has not been served before.
   Each trustee records the requests it released a share for.
5. With three shares, the reader rebuilds the record key and decrypts the record from the twin host.
6. The patient's monitor checks every minute. It accepts only witness-cosigned heads no older than ten minutes, checks each new head against the last, recomputes the root from the entries it downloads, opens every receipt carrying its tag and re-checks it. Anything it cannot reconcile is flagged, and once it has not verified a fresh, complete log for more than ten minutes, for any reason including no answer at all, it raises one `LOG_UNVERIFIABLE` warning per outage.

## The seven attacks

| Class | What the attacker tries (variants per trial) | What stops or catches it |
| --- | --- | --- |
| A1 read without logging | no entry<br>a rogue log, alone or with one dishonest witness<br>two trustees handing over their shares | Trustees require inclusion under a quorum-cosigned head, and two shares do not rebuild the key |
| A2 split view | show trustees a history with the receipt and the patient one without it<br>with one dishonest witness, the log splits the honest witnesses between the two histories<br>pin the patient to an old head | Any two quorums of 3 out of 4 share an honest witness, who refuses the second history. The monitor rejects uncosigned or stale heads |
| A3 remove entry after release | rewrite history, also with one dishonest witness and split honest witnesses<br>pin an old head<br>leave the entry out of the downloads<br>stop answering the patient at all | Consistency proofs, quorum intersection, root recomputation and the monitor's ten-minute deadline for a verified log |
| A4 replay | resend a served request to the same trustees, to other trustees, or later (trustees honest) | Per-trustee replay cache, freshness, and n < 2t so no two disjoint trustee quorums exist. Any repeat is reported |
| A5 widen scope | another category<br>swap the request after logging<br>after expiry<br>another patient<br>edit the hospital token | Signed scope, case and expiry, a request-to-receipt hash and the token signature |
| A6 frame a colleague | delegation names a colleague<br>escrow seals a colleague's ID<br>present a colleague's certificate | Delegation must name the signing reader, checked with escrow re-encryption and a signature under the certificate key |
| A7 receipt the patient cannot find or open | garbage patient copy<br>copy for another key<br>copy of another request<br>withhold the randomness<br>the hospital signs a consult with its own patient key, its own tags, or both | Trustees re-encrypt the patient copy, and check the patient key and tag against the patient's own enrolment |

## Negative controls

A harness that never fails proves little, so the experiment also switches off one defence at a time and checks that the claim is then refuted, or, for the two replay defences, that repeats show up.

```text
switched off                                         blocked     receipted   hidden+warn HIDDEN-NOWARN    NO-RECEIPT  repeats
trustees skip the log check                               15             0             0             0            45        0
trustees skip the replay check                             0            60             0             0             0       38
2-of-4 trustees (n >= 2t)                                  0            60             0             0             0       20
trustees skip the escrow check                            45             0             0             0            15        0
trustees skip the scope checks                            41             0             0             0            19        0
trustees skip the patient-copy check                      27             9             0             0            24        0
trustees take the patient key from the hospital           33             0             0             0            27        0
3 witnesses, quorum 2                                      0             0            85            35             0        0
monitor accepts uncosigned heads                           0             0            58            62             0        0
monitor accepts stale heads                                0             0            75            45             0        0
monitor has no deadline for an unverifiable log             0             0            47            13             0        0
```

## Gaps found in review

The first two came from our own review on 3 December, the third from a second review the same day. All three are kept as negative controls, so anyone can watch the earlier design fail.

- **The hospital could send the receipt to itself.** Trustees used to take the patient's key and tag from the consult token, which the hospital's policy service signs. A consult signed with a key and tag of the hospital's own passed every check, and the patient never saw a receipt. Trustees now check against what the patient registered at enrolment (`Trustee.register_patient`).
- **Two of three witnesses were not enough.** With one dishonest witness, the log could get the history with the receipt cosigned by witnesses 1 and 2 for the trustees, and a history without it cosigned by witnesses 1 and 3 for the patient. With four witnesses and a quorum of three, any two quorums share two witnesses, at least one of them honest.
- **A log that went silent was never reported.** The monitor warned about bad answers but returned quietly when it got no answer. It now warns once it has not verified a fresh, complete log for more than ten minutes, whatever the reason.

The review also found that the hospital's policy service received the patient's whole record object, private key included. It now gets only the public key and the tag key. The earlier harness missed these gaps because it had no attacker that thought like the hospital, its dishonest-witness attack let every honest witness see both histories, and no attacker simply stopped answering. A finite set of attacks can find counterexamples but cannot prove there are none. That is why the funded work includes a formal model of the protocol.

## What this demo does not do

- **Credentials are stand-ins.** The consult-scoped delegatable anonymous credentials of [Akil and Pallas (DPM 2026)](https://deic.uab.cat/dpm/dpm2026/resources/dpm2026-preproceedings.pdf) hide the reader from trustees and patient, and prove the escrow with verifiable encryption. Here they are plain Ed25519 certificates and signatures, and the escrow is checked by re-encryption, so trustees and patient see the reader's identity. With the real credentials, the patient sees a valid credential for the consult, and only the auditor can resolve who the reader is. Making the trustee checks work in zero knowledge is the main research question of the funded work.
- **The patient cannot check the auditor's answer.** The auditor is trusted for attribution, not for completeness.
- **One key per record category, set at enrolment.** A twin that keeps changing needs a fresh key per record version, so that one release cannot unlock later data. Not built yet.
- **Patient tags rotate monthly, and the patient, the hospital's policy service and the trustees can all compute them.** Within a month, anyone can link one patient's entries, and with outside knowledge, such as one known appointment time, that is a real leak. The planned ten-year measurement estimates this for a public observer and compares monthly tags with a fresh tag per entry.
- **Enrolment is trusted.** The host creates each record key and could keep a copy, and the patient's first registration with the trustees is not authenticated here.
- **Trustees see the request:** which category of which pseudonymous patient, under which case. The public log sees only a rotating tag, a hash, a ciphertext, and its size and timing.
- **One process, no network.** Timings are compute only. A deployment adds about two network round trips: one to the log and witnesses, and one to the trustees in parallel.
- **The log is a small stand-in.** `merkle.py` and `log.py` implement the RFC 9162 tree and quorum cosigning in about 250 lines, so the experiment runs anywhere with one dependency. The funded version moves to [Tessera](https://github.com/transparency-dev/tessera) and witnesses following the C2SP [tlog-witness](https://c2sp.org/tlog-witness) and [tlog-cosignature](https://c2sp.org/tlog-cosignature) specifications.
- **Not yet built:** emergency (break-glass) access, versioned record keys, the ten-year linkage measurement, FHIR server integration, and the real credential proofs.

## Relation to other work

- **Akil and Pallas, [Regulatorily Aligned Consult-Scoped Anonymous Credentials with Accountable Transparency for EHDS-based Health Data Access](https://deic.uab.cat/dpm/dpm2026/resources/dpm2026-preproceedings.pdf), DPM 2026 pre-proceedings, pp. 137–153.** Consult-scoped delegation, case binding and auditor-resolvable identity. That design trusts the gateway to log, while this project makes logging a precondition for the key.
- **Kroll, Felten and Boneh, ["Secure protocols for accountable warrant execution"](https://www.cs.princeton.edu/~felten/warrant-paper.pdf) (2014).** Data sources, an investigator, a court, decryption authorities and an auditor. Access needs the court's order, and the auditor's log lets anyone count orders. The person whose data is accessed has no role. The closest earlier design for accountable, threshold-style access. This project makes the key release depend on a receipt addressed to that person, and adds delegation to software agents.
- **Pulls, Peeters and Wouters, "Distributed privacy-preserving transparency logging", WPES 2013, and Peeters and Pulls, "Insynd", 2015.** Logs of data processing addressed to the individual user, unlinkable to outsiders, with an untrusted log server. There, the service provider still decides to log. Here, the key is not released unless the log entry exists.
- **Transparent (accountable) decryption** (Ryan 2017, Li et al. 2023, and Cheval, Moreira and Ryan 2023). Key release that leaves evidence in a log. This project adds health-specific delegation, scope binding, framing resistance and patient-side checking.
- **TwinLLM.** Hash-chains every query-tool call and signs anchors of the chain every ten minutes. An exported anchor kept elsewhere guards against the key and anchors being replaced. An anchor proves what was recorded, not that every access was. This prototype is the multi-party step: the key is not released unless the access is recorded where the patient can check it.
- **Certificate Transparency** (RFC 9162). The Merkle tree, inclusion proofs and consistency proofs follow it exactly. Witness cosigning follows the same idea as the C2SP tlog-witness ecosystem (transparency.dev).

## Layout

```text
src/readreceipts/
  crypto.py      Ed25519, X25519 seal with checkable randomness, AES-GCM, Shamir 3-of-5
  merkle.py      RFC 9162 tree, inclusion and consistency proofs
  log.py         signed tree heads, witnesses that cosign only consistent extensions
  protocol.py    certificates, consult authorisation, requests, receipts, trustees, host, auditor
  monitor.py     the patient's monitor
  synthetic.py   synthetic cohort, optional Synthea FHIR loader
  world.py       wiring and the honest read path
  attacks.py     the seven attack classes and the scoring
  experiment.py  the deciding experiment and negative controls
tests/           unit tests
```

## Licence and AI use

The code is Apache-2.0 (`LICENSE`), the documentation CC BY 4.0, and generated data CC0 1.0. Every file carries an SPDX tag. The code was drafted with Claude (Anthropic). The author reviewed everything and is responsible for every claim.
