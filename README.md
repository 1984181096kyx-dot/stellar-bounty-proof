# Stellar Bounty Proof

**On-chain delivery receipts for freelance / bounty work, on Stellar testnet.**

When a freelancer delivers a file (a translation, a report, a design) and a
client pays for it, both sides later need to prove *what* was delivered and
*that the payment was for that exact delivery*. Screenshots and chat logs are
easy to dispute. Stellar Bounty Proof makes the link cryptographic and
publicly verifiable:

1. **Anchor** — the deliverer writes the delivery file's SHA-256 into their
   Stellar account data (`delivery:<invoice-id> = <sha256 hex>`, via a
   `manageData` operation) and puts the same digest in the transaction's
   hash memo.
2. **Pay — two paths, same hash memo either way:**
   - **Direct pay** — the payer sends XLM with the delivery hash as the
     transaction hash memo, so the payment itself names the exact file it
     pays for.
   - **Escrow** — before work starts, the payer locks XLM in a Stellar
     *claimable balance* (the network's native escrow primitive) claimable
     by the deliverer, tagged with the delivery hash memo. The deliverer
     anchors the delivery, then claims the locked balance with the same
     hash memo. The money is visibly locked up front — no "trust me, I'll
     pay" — and the claim is bound to the exact delivered file.
3. **Verify** — anyone can re-hash the file and check the transactions on
   Horizon: successful, memo equals the file hash, amount and
   destination/claimant match the invoice, and (escrow) the claim
   references the locked balance. No trust in either party required.

## Who it's for

Freelancers and bounty hunters (e.g. localization / content work paid per
deliverable) and the clients paying them, who want a cheap, tamper-evident
delivery-and-payment receipt without a platform middleman.

> **Honest scope:** this is a **testnet demo**. It runs only against Stellar
> testnet (Friendbot-funded accounts, valueless testnet XLM). It does not
> touch mainnet or real money. The same code paths would work on mainnet,
> but that is out of scope here.

## How to run

Requires Python 3.10+.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt

# 1. Hash a delivery file
.venv/bin/python -m stellar_proof hash examples/sample-delivery.md

# 2. Create + Friendbot-fund testnet accounts (secret printed once; store it
#    securely, never commit it)
.venv/bin/python -m stellar_proof new-account --role deliverer
.venv/bin/python -m stellar_proof new-account --role payer

# 3. Anchor the delivery hash (deliverer)
DELIVERER_SECRET=S... .venv/bin/python -m stellar_proof anchor \
  --invoice INV-2026-001 --file examples/sample-delivery.md

# 4. Pay for the delivery (payer), memo = delivery hash
PAYER_SECRET=S... .venv/bin/python -m stellar_proof pay \
  --to <deliverer-public-key> --amount 12.5 \
  --file examples/sample-delivery.md

# 5. Verify the payment against the file (anyone, no secret needed)
.venv/bin/python -m stellar_proof verify \
  --tx <payment-tx-hash> --file examples/sample-delivery.md \
  --to <deliverer-public-key> --amount 12.5
```

### Escrow path instead of direct pay

```bash
# 1. Payer locks funds before delivery (prints the claimable balance ID)
PAYER_SECRET=S... .venv/bin/python -m stellar_proof escrow-lock \
  --to <deliverer-public-key> --amount 5 \
  --file examples/sample-delivery.md

# 2. Deliverer anchors the delivery (step 3 above), then claims
DELIVERER_SECRET=S... .venv/bin/python -m stellar_proof escrow-claim \
  --balance-id <balance-id-from-lock> --file examples/sample-delivery.md

# 3. Anyone verifies the lock+claim pair against the file (no secret)
.venv/bin/python -m stellar_proof verify-escrow \
  --lock-tx <lock-tx-hash> --claim-tx <claim-tx-hash> \
  --file examples/sample-delivery.md \
  --to <deliverer-public-key> --amount 5 --balance-id <balance-id>
```

> **Escrow limitation (honest):** the claim predicate is unconditional in
> this demo, so the deliverer *can* claim before anchoring — the hash-memo
> trail makes that publicly visible, but does not prevent it. Production
> use should add a time-bounded refund predicate for the payer and/or a
> 2-of-2 multisig / Soroban contract for dispute release.

Secrets are read from environment variables only — never from CLI arguments —
so they stay out of shell history and process listings.

### Resilience note

The public testnet Horizon account endpoint intermittently returns HTTP 500
(observed while building this). Account loading and transaction submission
therefore fall back to the Soroban RPC endpoint
(`https://soroban-testnet.stellar.org`): the identical signed transaction is
resubmitted, so the hash is unchanged and nothing can double-spend.
Verification reads transaction/operation records from Horizon.

## Tests

Offline unit tests (hashing, memo encoding, verification logic with mocked
Horizon records) — no network needed:

```bash
.venv/bin/python -m unittest discover tests -v
# Ran 18 tests ... OK
```

## Verification (live testnet run, 2026-12-28)

A real end-to-end run against Stellar testnet. Delivery file:
[`examples/sample-delivery.md`](examples/sample-delivery.md)
(EN→ZH localization sample, invoice `INV-2026-001`).

| Item | Value |
| --- | --- |
| Delivery SHA-256 | `01e56cb33396dffaf39f91f367c7cc87c937eaa3ba25a9be2752627b298ae06e` |
| Deliverer account | `GC3GMJZYIZHYHDS6BU6ROWIQZJF5MCMUFX6WYELKV63X7AQRNEQLBJ7W` |
| Payer account | `GCQZZ2LAJ7DQGTBMYXEIKLZI6MP4IRCMDD2QYT3JAYG36MV3X4IKB4VO` |
| Anchor tx (manageData + hash memo) | [`5df7ea56ba19aa13ece97455f7b977189e0b9bd24add6c131e048d4216e90445`](https://horizon-testnet.stellar.org/transactions/5df7ea56ba19aa13ece97455f7b977189e0b9bd24add6c131e048d4216e90445) (ledger 6490682) |
| Payment tx (12.5 testnet XLM, hash memo) | [`eab86cca346f7d661e5fd5e9289126e0f911f4401b060567ee3b504331eb0fae`](https://horizon-testnet.stellar.org/transactions/eab86cca346f7d661e5fd5e9289126e0f911f4401b060567ee3b504331eb0fae) (ledger 6490683) |

The anchor transaction's `manage_data` operation is
`delivery:INV-2026-001 = 01e56cb3…ae06e` (the full hex digest), and both
transactions carry hash memo `AeVsszOW3/rzn5HzZ8fMh8k36qO6Jam+J1JieymK4G4=`
(base64 of the digest bytes). Reproduce the check yourself:

```bash
.venv/bin/python -m stellar_proof verify \
  --tx eab86cca346f7d661e5fd5e9289126e0f911f4401b060567ee3b504331eb0fae \
  --file examples/sample-delivery.md \
  --to GC3GMJZYIZHYHDS6BU6ROWIQZJF5MCMUFX6WYELKV63X7AQRNEQLBJ7W \
  --amount 12.5
# PASS
#   [x] transaction_successful: True
#   [x] memo_matches_delivery_hash: ...
#   [x] payment_amount_and_destination: expected 12.5 XLM -> GC3GMJ...
```

Explorer links (testnet):
[anchor tx](https://stellar.expert/explorer/testnet/tx/5df7ea56ba19aa13ece97455f7b977189e0b9bd24add6c131e048d4216e90445) ·
[payment tx](https://stellar.expert/explorer/testnet/tx/eab86cca346f7d661e5fd5e9289126e0f911f4401b060567ee3b504331eb0fae)

### Escrow path — live testnet run, 2026-12-29

Same delivery file and hash, run end-to-end with this repo's own
`escrow-lock` → `anchor` → `escrow-claim` → `verify-escrow` commands
(fresh Friendbot-funded accounts). Full record in
[`evidence.json`](evidence.json).

| Item | Value |
| --- | --- |
| Payer account | `GCYAOZXY7DVB32MM5N44MGT746CBJTBBH6BTYDHSZ52U3SA7GVO6GO7L` |
| Deliverer (claimant) | `GACXDNY24IGOWGPUYCJ45UIXROZCQ5GBA63K7KAXREKDS4HCMB2TYOBB` |
| Escrow lock tx (5 testnet XLM claimable balance, hash memo) | [`1611bc67ca299c0405fda84d8d12723c9489535d63afba7d7ec8453fed63b865`](https://horizon-testnet.stellar.org/transactions/1611bc67ca299c0405fda84d8d12723c9489535d63afba7d7ec8453fed63b865) (ledger 6490818) |
| Claimable balance ID | `000000008d19d86a90b883445df8f585232201520b9fca6b0393a5a9ef77311b3415446f` |
| Anchor tx (`delivery:INV-2026-002`, hash memo) | [`94eb0c803294761ba06b068a5699667849041deeeb33c833889569d2865b475b`](https://horizon-testnet.stellar.org/transactions/94eb0c803294761ba06b068a5699667849041deeeb33c833889569d2865b475b) (ledger 6490819) |
| Escrow claim tx (hash memo) | [`5d0dd78ab5f4f38f1825baaca837e0bce74187602fb5314d41d77487e158d4fd`](https://horizon-testnet.stellar.org/transactions/5d0dd78ab5f4f38f1825baaca837e0bce74187602fb5314d41d77487e158d4fd) (ledger 6490820) |

Reproduce the check yourself (no secret needed):

```bash
.venv/bin/python -m stellar_proof verify-escrow \
  --lock-tx 1611bc67ca299c0405fda84d8d12723c9489535d63afba7d7ec8453fed63b865 \
  --claim-tx 5d0dd78ab5f4f38f1825baaca837e0bce74187602fb5314d41d77487e158d4fd \
  --file examples/sample-delivery.md \
  --to GACXDNY24IGOWGPUYCJ45UIXROZCQ5GBA63K7KAXREKDS4HCMB2TYOBB \
  --amount 5 \
  --balance-id 000000008d19d86a90b883445df8f585232201520b9fca6b0393a5a9ef77311b3415446f
# PASS (6/6 checks)
```

## Project layout

```
stellar_proof/core.py   hashing, memo encoding, anchor/pay/escrow/verify
stellar_proof/cli.py    hash / new-account / anchor / pay / escrow-lock /
                        escrow-claim / verify / verify-escrow commands
tests/test_core.py      18 offline unit tests (mocked Horizon records)
examples/               sample delivery file used in the live runs
evidence.json           recorded testnet runs (direct pay + escrow)
```

Built with the official [stellar-sdk](https://github.com/StellarCN/py-stellar-base)
(Python) for Stellar Hacks: Full Orbit. MIT licensed. — Moonlit Dream
