"""Command-line interface for Stellar Bounty Proof (testnet only).

Secrets are read from environment variables, never from arguments, so they
do not leak into shell history or process listings:

  DELIVERER_SECRET   secret key of the account anchoring the delivery
  PAYER_SECRET       secret key of the account paying for the delivery
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from stellar_sdk import Keypair

from .core import StellarProof, sha256_file


def _secret(env_name: str) -> str:
    value = os.environ.get(env_name, "").strip()
    if not value:
        sys.exit(f"error: set {env_name} in the environment first")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stellar-proof",
        description="Anchor a delivery file hash on Stellar testnet and "
        "verify a payment memo against it. Testnet demo only.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hash", help="print SHA-256 of a delivery file")
    p.add_argument("file")

    p = sub.add_parser("new-account", help="generate a keypair + Friendbot-fund it")
    p.add_argument("--role", default="account")

    p = sub.add_parser("anchor", help="anchor delivery hash via manageData")
    p.add_argument("--invoice", required=True)
    p.add_argument("--file", required=True)

    p = sub.add_parser("pay", help="pay XLM with delivery hash as memo")
    p.add_argument("--to", required=True, help="destination public key")
    p.add_argument("--amount", required=True, help="amount in testnet XLM")
    p.add_argument("--file", required=True, help="delivery file to hash")

    p = sub.add_parser(
        "escrow-lock", help="lock XLM in a claimable balance for the deliverer")
    p.add_argument("--to", required=True, help="claimant (deliverer) public key")
    p.add_argument("--amount", required=True, help="amount in testnet XLM")
    p.add_argument("--file", required=True, help="delivery file to hash")

    p = sub.add_parser("escrow-claim", help="claim a locked claimable balance")
    p.add_argument("--balance-id", required=True, help="claimable balance ID")
    p.add_argument("--file", required=True, help="delivery file to hash")

    p = sub.add_parser(
        "verify-escrow", help="verify an escrow lock+claim pair against a file")
    p.add_argument("--lock-tx", required=True, help="escrow lock tx hash")
    p.add_argument("--claim-tx", required=True, help="escrow claim tx hash")
    p.add_argument("--file", required=True)
    p.add_argument("--to", required=True, help="expected claimant public key")
    p.add_argument("--amount", required=True, help="expected amount in XLM")
    p.add_argument("--balance-id", help="expected claimable balance ID")

    p = sub.add_parser("verify", help="verify a payment tx against a delivery file")
    p.add_argument("--tx", required=True, help="payment transaction hash")
    p.add_argument("--file", required=True)
    p.add_argument("--to", required=True, help="expected destination public key")
    p.add_argument("--amount", required=True, help="expected amount in XLM")

    args = parser.parse_args(argv)
    client = StellarProof()

    if args.command == "hash":
        print(sha256_file(args.file))
        return 0

    if args.command == "new-account":
        kp = Keypair.random()
        client.fund_with_friendbot(kp.public_key)
        # Secret is printed once for the operator to store securely;
        # it is never written to disk by this tool.
        print(json.dumps({
            "role": args.role,
            "public_key": kp.public_key,
            "secret": kp.secret,
            "funded": "friendbot testnet",
        }, indent=2))
        return 0

    if args.command == "anchor":
        digest = sha256_file(args.file)
        result = client.anchor_delivery(_secret("DELIVERER_SECRET"), args.invoice, digest)
        print(json.dumps({"invoice": args.invoice, "sha256": digest,
                          "tx_hash": result["hash"]}, indent=2))
        return 0

    if args.command == "pay":
        digest = sha256_file(args.file)
        result = client.pay_for_delivery(
            _secret("PAYER_SECRET"), args.to, args.amount, digest)
        print(json.dumps({"sha256": digest, "amount_xlm": args.amount,
                          "to": args.to, "tx_hash": result["hash"]}, indent=2))
        return 0

    if args.command == "escrow-lock":
        digest = sha256_file(args.file)
        result = client.escrow_lock(
            _secret("PAYER_SECRET"), args.to, args.amount, digest)
        print(json.dumps({"sha256": digest, "amount_xlm": args.amount,
                          "claimant": args.to, "tx_hash": result["hash"],
                          "balance_id": result.get("balance_id")}, indent=2))
        return 0

    if args.command == "escrow-claim":
        digest = sha256_file(args.file)
        result = client.escrow_claim(
            _secret("DELIVERER_SECRET"), args.balance_id, digest)
        print(json.dumps({"sha256": digest, "balance_id": args.balance_id,
                          "tx_hash": result["hash"]}, indent=2))
        return 0

    if args.command == "verify-escrow":
        result = client.verify_escrow(
            args.lock_tx,
            args.claim_tx,
            expected_digest=sha256_file(args.file),
            expected_claimant=args.to,
            expected_amount=args.amount,
            expected_balance_id=args.balance_id,
        )
        print(result.summary())
        return 0 if result.ok else 1

    if args.command == "verify":
        result = client.verify_payment(
            args.tx,
            expected_digest=sha256_file(args.file),
            expected_destination=args.to,
            expected_amount=args.amount,
        )
        print(result.summary())
        return 0 if result.ok else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
