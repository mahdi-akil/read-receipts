<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 Mahdi Akil -->

# Read receipts for health twins

**Work in progress.**

A health twin's records should be readable only after the request has been written into a public log, where the patient's own monitor finds it. Every key release would then leave a receipt the patient can check, one the hospital, the log operator or an AI agent cannot quietly skip.

## Claim we want to test

Twin records are encrypted under keys that independent trustees release (any 3 of 5) only for requests already in an append-only log cosigned by a quorum of witnesses (3 of 4). If at most two trustees and one witness misbehave, then:

1. every completed routine key release is covered by an earlier receipt in the witnessed log, which the enrolled patient's key opens and which binds the reader's credential to the case, data category and time window of a signed authorisation; and
2. the patient's monitor, online and checking every minute, either retrieves that receipt or warns within an hour of the release that it cannot verify a fresh, complete log.

The warning is about the log, not about a particular receipt. The claim is refuted if any attack in a red-team harness gets a key released without such a receipt, even if something is flagged, or keeps a receipt from the patient without a warning within the hour.

Assumed: enrolment is done correctly (the host creates the record keys and keeps no copy; the patient's app registers its key and tag key with the trustees). Out of scope: data already held in plaintext outside the key-release path, three or more trustees or two or more witnesses colluding, what an authorised reader does with data after decrypting it, and emergency access.

## Plan and status

- [x] Append-only Merkle log following RFC 9162 (`merkle.py`)
- [x] Crypto helpers: signatures, sealing with a re-encryption check, Shamir 3-of-5 key sharing (`crypto.py`)
- [x] Transparency log with witness cosigning (`log.py`)
- [x] Consult-scoped read path with log-gated key release, for clinicians and AI agents, building on our [DPM 2026 paper](https://deic.uab.cat/dpm/dpm2026/resources/dpm2026-preproceedings.pdf) (`protocol.py`, `world.py`, synthetic patients in `synthetic.py`)
- [x] The patient's monitor: checks the log every minute, accepts only fresh, witness-cosigned heads, opens the patient's receipts, and warns when it has not been able to verify a fresh, complete log for more than ten minutes, whether the log answers wrongly or not at all (`monitor.py`)
- [x] Fixes from review (see below)
- [x] Attack harness: seven attack classes, scored against what the attacker decrypted and what the trustees released, not against the log (`attacks.py`)
- [ ] One-command experiment with negative controls, on synthetic data only

For now the credentials are stand-ins: plain signatures take the place of the anonymous credentials from the DPM paper. The note at the top of `protocol.py` explains what that changes.

## Holes found in review

- **The hospital could send the receipt to itself.** Trustees took the patient's key and tag from the consult token, which the hospital's policy service signs. A consult signed with a key and tag of the hospital's own passed every check, and the patient never saw a receipt. Now the patient's app registers its key and tag key with each trustee at enrolment, and trustees check against that (`Trustee.register_patient`).
- **Two of three witnesses were not enough.** With one dishonest witness, the log could get the history with the receipt cosigned by witnesses 1 and 2 for the trustees, and a history without it cosigned by witnesses 1 and 3 for the patient. Now there are four witnesses and a quorum of three, so any two quorums share at least two witnesses, one of whom is honest.
- **The hospital's policy service held the patient's private key object** in this prototype. It now gets only the public key and the tag key (`PatientEnrolment`).
- **A log that went silent was never reported.** The monitor only warned about bad answers, not about no answer. It now warns once it has not verified a fresh, complete log for more than ten minutes, for any reason. This was fixed before the monitor was published.

## Run the tests

You need Python 3.10 or newer. The only dependency is `cryptography`.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
PYTHONPATH=src .venv/bin/python -m unittest discover -s tests
```

## Licence

The code is Apache-2.0 (`LICENSE`), the documentation CC BY 4.0, and generated data CC0 1.0. AI tools (Claude, Anthropic) assist with drafting code and text; the 3 December review also used ChatGPT (OpenAI). The author reviews and is responsible for every claim.
