"""Core logic for Stellar Bounty Proof.

Anchors a delivery file's SHA-256 on Stellar testnet and verifies that a
payment transaction references the same hash in its memo. Two payment
paths: direct pay, and escrow (payer locks XLM in a claimable balance
before delivery; deliverer claims it after anchoring the delivery).

Testnet only. No mainnet funds are ever touched by this tool.
"""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

from stellar_sdk import (
    Asset,
    Keypair,
    Network,
    Server,
    SorobanServer,
    TransactionBuilder,
)
from stellar_sdk.client.requests_client import RequestsClient
from stellar_sdk.operation import (
    ClaimClaimableBalance,
    Claimant,
    ClaimPredicate,
    CreateClaimableBalance,
    ManageData,
    Payment,
)

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
RPC_TESTNET = "https://soroban-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"
NETWORK_PASSPHRASE = Network.TESTNET_NETWORK_PASSPHRASE

# manageData limits on Stellar: name <= 64 bytes, value <= 64 bytes.
# A hex SHA-256 is exactly 64 chars, so it fits as the value verbatim.
DATA_NAME_PREFIX = "delivery:"


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of *data*."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Return the hex SHA-256 digest of a file, streamed in chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 64), b""):
            h.update(chunk)
    return h.hexdigest()


def digest_bytes(hex_digest: str) -> bytes:
    """Validate a hex SHA-256 digest and return its 32 raw bytes."""
    try:
        raw = bytes.fromhex(hex_digest.strip().lower())
    except ValueError as exc:
        raise ValueError(f"not a hex digest: {hex_digest!r}") from exc
    if len(raw) != 32:
        raise ValueError(f"SHA-256 digest must be 32 bytes, got {len(raw)}")
    return raw


def data_name(invoice_id: str) -> str:
    """manageData entry name for an invoice, e.g. ``delivery:INV-001``."""
    name = f"{DATA_NAME_PREFIX}{invoice_id.strip()}"
    if not invoice_id.strip():
        raise ValueError("invoice_id must not be empty")
    if len(name.encode("utf-8")) > 64:
        raise ValueError("invoice_id too long: manageData name exceeds 64 bytes")
    return name


def memo_hash_b64(hex_digest: str) -> str:
    """Base64 form Horizon returns for a hash memo of this digest."""
    return base64.b64encode(digest_bytes(hex_digest)).decode("ascii")


def normalize_amount(amount: str) -> str:
    """Validate a positive XLM amount string with <=7 decimal places."""
    try:
        value = Decimal(str(amount))
    except InvalidOperation as exc:
        raise ValueError(f"invalid amount: {amount!r}") from exc
    if value <= 0:
        raise ValueError("amount must be positive")
    if -value.as_tuple().exponent > 7:
        raise ValueError("XLM amounts support at most 7 decimal places")
    return format(value.normalize(), "f")


@dataclass
class VerificationResult:
    ok: bool
    checks: dict[str, bool]
    details: dict[str, str]

    def summary(self) -> str:
        lines = [f"{'PASS' if self.ok else 'FAIL'}"]
        for name, passed in self.checks.items():
            lines.append(f"  [{'x' if passed else ' '}] {name}: {self.details.get(name, '')}")
        return "\n".join(lines)


def verify_records(
    tx_record: dict,
    operations: list[dict],
    *,
    expected_digest: str,
    expected_destination: str,
    expected_amount: str,
) -> VerificationResult:
    """Pure verification of Horizon records (mockable, no network).

    Checks: transaction succeeded, memo is a hash memo equal to the delivery
    digest, and some payment operation pays the expected amount of native
    XLM to the expected destination.
    """
    expected_b64 = memo_hash_b64(expected_digest)
    memo_ok = (
        tx_record.get("memo_type") == "hash"
        and tx_record.get("memo") == expected_b64
    )
    want_amount = Decimal(normalize_amount(expected_amount))
    payment_ok = False
    seen = []
    for op in operations:
        if op.get("type") != "payment":
            continue
        seen.append(f"{op.get('amount')} {op.get('asset_type')} -> {op.get('to')}")
        if (
            op.get("asset_type") == "native"
            and op.get("to") == expected_destination
            and Decimal(str(op.get("amount", "0"))) == want_amount
        ):
            payment_ok = True
    checks = {
        "transaction_successful": bool(tx_record.get("successful")),
        "memo_matches_delivery_hash": memo_ok,
        "payment_amount_and_destination": payment_ok,
    }
    details = {
        "transaction_successful": str(tx_record.get("successful")),
        "memo_matches_delivery_hash": f"memo={tx_record.get('memo')!r} expected={expected_b64!r}",
        "payment_amount_and_destination": (
            f"expected {want_amount} XLM -> {expected_destination}; seen: {seen or 'none'}"
        ),
    }
    return VerificationResult(ok=all(checks.values()), checks=checks, details=details)


def validate_balance_id(balance_id: str) -> str:
    """Validate a claimable-balance ID (72 hex chars: 4-byte type + hash)."""
    value = balance_id.strip().lower()
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"not a hex balance id: {balance_id!r}") from exc
    if len(raw) != 36 or raw[:4] != b"\x00\x00\x00\x00":
        raise ValueError(
            "claimable balance id must be 72 hex chars starting with 00000000"
        )
    return value


def balance_id_from_result_xdr(result_xdr: str) -> str:
    """Extract the claimable-balance ID from a create-escrow tx result XDR.

    Reading it from the result avoids a Horizon /claimable_balances query
    (that endpoint intermittently returns HTTP 500 on testnet).
    """
    from stellar_sdk import xdr

    result = xdr.TransactionResult.from_xdr(result_xdr)
    op_result = result.result.results[0].tr.create_claimable_balance_result
    return validate_balance_id("00000000" + op_result.balance_id.v0.hash.hex())


def verify_escrow_records(
    lock_tx: dict,
    lock_ops: list[dict],
    claim_tx: dict,
    claim_ops: list[dict],
    *,
    expected_digest: str,
    expected_claimant: str,
    expected_amount: str,
    expected_balance_id: str | None = None,
) -> VerificationResult:
    """Pure verification of an escrow lock+claim pair (mockable, no network).

    Checks: both transactions succeeded, both carry the delivery hash as
    hash memo, the lock creates a native claimable balance of the expected
    amount for the expected claimant, and the claim claims that balance
    (same balance ID when the lock record exposes one).
    """
    expected_b64 = memo_hash_b64(expected_digest)
    want_amount = Decimal(normalize_amount(expected_amount))

    def memo_ok(tx: dict) -> bool:
        return tx.get("memo_type") == "hash" and tx.get("memo") == expected_b64

    lock_ok = False
    lock_balance_id = None
    seen_lock = []
    for op in lock_ops:
        if op.get("type") != "create_claimable_balance":
            continue
        claimants = [c.get("destination") for c in op.get("claimants", [])]
        # Horizon names this field "asset" ("native") on
        # create_claimable_balance operations, unlike payment's asset_type.
        asset = op.get("asset") or op.get("asset_type")
        seen_lock.append(f"{op.get('amount')} {asset} -> {claimants}")
        lock_balance_id = op.get("balance_id") or lock_balance_id
        if (
            asset == "native"
            and Decimal(str(op.get("amount", "0"))) == want_amount
            and expected_claimant in claimants
        ):
            lock_ok = True

    want_balance_id = (
        validate_balance_id(expected_balance_id)
        if expected_balance_id
        else (lock_balance_id.lower() if lock_balance_id else None)
    )
    claim_ok = False
    seen_claim = []
    for op in claim_ops:
        if op.get("type") != "claim_claimable_balance":
            continue
        seen_claim.append(str(op.get("balance_id")))
        if want_balance_id is None or (
            str(op.get("balance_id", "")).lower() == want_balance_id
        ):
            claim_ok = True

    checks = {
        "lock_transaction_successful": bool(lock_tx.get("successful")),
        "claim_transaction_successful": bool(claim_tx.get("successful")),
        "lock_memo_matches_delivery_hash": memo_ok(lock_tx),
        "claim_memo_matches_delivery_hash": memo_ok(claim_tx),
        "escrow_amount_and_claimant": lock_ok,
        "claim_references_escrow_balance": claim_ok,
    }
    details = {
        "lock_transaction_successful": str(lock_tx.get("successful")),
        "claim_transaction_successful": str(claim_tx.get("successful")),
        "lock_memo_matches_delivery_hash": (
            f"memo={lock_tx.get('memo')!r} expected={expected_b64!r}"
        ),
        "claim_memo_matches_delivery_hash": (
            f"memo={claim_tx.get('memo')!r} expected={expected_b64!r}"
        ),
        "escrow_amount_and_claimant": (
            f"expected {want_amount} XLM claimable by {expected_claimant}; "
            f"seen: {seen_lock or 'none'}"
        ),
        "claim_references_escrow_balance": (
            f"expected balance {want_balance_id}; seen: {seen_claim or 'none'}"
        ),
    }
    return VerificationResult(ok=all(checks.values()), checks=checks, details=details)


class StellarProof:
    """Thin testnet client built on the official stellar-sdk."""

    def __init__(
        self,
        horizon_url: str = HORIZON_TESTNET,
        rpc_url: str = RPC_TESTNET,
    ):
        # Short timeouts so a sick Horizon fails fast into the RPC fallback
        # instead of stalling for minutes on SDK-default retries.
        self.server = Server(
            horizon_url,
            client=RequestsClient(num_retries=1, request_timeout=15,
                                  post_timeout=20),
        )
        self.rpc = SorobanServer(rpc_url)

    def _load_account(self, public_key: str):
        """Load account sequence via Horizon, falling back to Soroban RPC.

        The public testnet Horizon account endpoint intermittently returns
        HTTP 500; the RPC ledger-entry read is an equivalent source.
        """
        try:
            return self.server.load_account(public_key)
        except Exception:
            return self.rpc.load_account(public_key)

    def _submit(self, tx) -> dict:
        """Submit via Horizon; on transport failure resubmit the identical
        signed transaction via Soroban RPC (same hash, so no double-spend)
        and poll until it lands."""
        try:
            return self.server.submit_transaction(tx)
        except Exception:
            sent = self.rpc.send_transaction(tx)
            if sent.status.value == "ERROR":
                raise RuntimeError(f"RPC rejected transaction: {sent}")
            done = self.rpc.poll_transaction(sent.hash)
            if done.status.value != "SUCCESS":
                raise RuntimeError(f"transaction did not succeed: {done.status}")
            return {"hash": sent.hash, "ledger": done.ledger,
                    "successful": True, "via": "soroban-rpc"}

    def fund_with_friendbot(self, public_key: str) -> dict:
        """Ask Friendbot to create/fund a testnet account (free, testnet)."""
        import requests

        resp = requests.get(FRIENDBOT, params={"addr": public_key}, timeout=60)
        resp.raise_for_status()
        return resp.json()

    def anchor_delivery(self, secret: str, invoice_id: str, hex_digest: str) -> dict:
        """Write ``delivery:<invoice> = <sha256 hex>`` via manageData.

        The transaction also carries the digest as a hash memo, so the proof
        is visible both in account data and in the transaction itself.
        """
        kp = Keypair.from_secret(secret)
        account = self._load_account(kp.public_key)
        tx = (
            TransactionBuilder(account, NETWORK_PASSPHRASE, base_fee=100)
            .append_operation(ManageData(data_name(invoice_id), hex_digest.lower()))
            .add_hash_memo(digest_bytes(hex_digest))
            .set_timeout(180)
            .build()
        )
        tx.sign(kp)
        return self._submit(tx)

    def pay_for_delivery(
        self, secret: str, destination: str, amount: str, hex_digest: str
    ) -> dict:
        """Pay testnet XLM with the delivery hash as the hash memo."""
        kp = Keypair.from_secret(secret)
        account = self._load_account(kp.public_key)
        tx = (
            TransactionBuilder(account, NETWORK_PASSPHRASE, base_fee=100)
            .append_operation(
                Payment(destination, Asset.native(), normalize_amount(amount))
            )
            .add_hash_memo(digest_bytes(hex_digest))
            .set_timeout(180)
            .build()
        )
        tx.sign(kp)
        return self._submit(tx)

    def escrow_lock(
        self, secret: str, claimant: str, amount: str, hex_digest: str
    ) -> dict:
        """Lock testnet XLM in a claimable balance for the deliverer.

        Second payment path (escrow): the payer locks funds *before*
        delivery in Stellar's native claimable-balance escrow, tagged with
        the delivery hash memo. The deliverer claims after anchoring the
        delivery. Returns the submit result plus ``balance_id`` extracted
        from the result XDR when Horizon provides one.
        """
        kp = Keypair.from_secret(secret)
        account = self._load_account(kp.public_key)
        tx = (
            TransactionBuilder(account, NETWORK_PASSPHRASE, base_fee=100)
            .append_operation(
                CreateClaimableBalance(
                    asset=Asset.native(),
                    amount=normalize_amount(amount),
                    claimants=[
                        Claimant(
                            destination=claimant,
                            predicate=ClaimPredicate.predicate_unconditional(),
                        )
                    ],
                )
            )
            .add_hash_memo(digest_bytes(hex_digest))
            .set_timeout(180)
            .build()
        )
        tx.sign(kp)
        result = self._submit(tx)
        if result.get("result_xdr"):
            result["balance_id"] = balance_id_from_result_xdr(result["result_xdr"])
        return result

    def escrow_claim(self, secret: str, balance_id: str, hex_digest: str) -> dict:
        """Claim a locked claimable balance, memo = delivery hash."""
        kp = Keypair.from_secret(secret)
        account = self._load_account(kp.public_key)
        tx = (
            TransactionBuilder(account, NETWORK_PASSPHRASE, base_fee=100)
            .append_operation(
                ClaimClaimableBalance(balance_id=validate_balance_id(balance_id))
            )
            .add_hash_memo(digest_bytes(hex_digest))
            .set_timeout(180)
            .build()
        )
        tx.sign(kp)
        return self._submit(tx)

    def verify_escrow(
        self,
        lock_tx_hash: str,
        claim_tx_hash: str,
        *,
        expected_digest: str,
        expected_claimant: str,
        expected_amount: str,
        expected_balance_id: str | None = None,
    ) -> VerificationResult:
        """Fetch lock+claim transactions from Horizon and verify the pair."""
        def fetch(tx_hash: str):
            tx_record = self.server.transactions().transaction(tx_hash).call()
            ops_page = self.server.operations().for_transaction(tx_hash).call()
            return tx_record, ops_page.get("_embedded", {}).get("records", [])

        lock_tx, lock_ops = fetch(lock_tx_hash)
        claim_tx, claim_ops = fetch(claim_tx_hash)
        return verify_escrow_records(
            lock_tx,
            lock_ops,
            claim_tx,
            claim_ops,
            expected_digest=expected_digest,
            expected_claimant=expected_claimant,
            expected_amount=expected_amount,
            expected_balance_id=expected_balance_id,
        )

    def verify_payment(
        self,
        tx_hash: str,
        *,
        expected_digest: str,
        expected_destination: str,
        expected_amount: str,
    ) -> VerificationResult:
        """Fetch a transaction + its operations from Horizon and verify."""
        tx_record = self.server.transactions().transaction(tx_hash).call()
        ops_page = self.server.operations().for_transaction(tx_hash).call()
        operations = ops_page.get("_embedded", {}).get("records", [])
        return verify_records(
            tx_record,
            operations,
            expected_digest=expected_digest,
            expected_destination=expected_destination,
            expected_amount=expected_amount,
        )

    def account_data(self, public_key: str) -> dict[str, str]:
        """Return decoded manageData entries of an account."""
        record = self.server.accounts().account_id(public_key).call()
        return {
            name: base64.b64decode(value).decode("utf-8", "replace")
            for name, value in record.get("data", {}).items()
        }
