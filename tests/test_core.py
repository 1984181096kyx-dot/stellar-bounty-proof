"""Offline unit tests: hashing, memo encoding, verification logic.

Run:  python -m pytest tests/ -q     (or: python -m unittest discover tests)
No network access is needed; Horizon records are mocked as plain dicts.
"""
import base64
import hashlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from stellar_proof.core import (  # noqa: E402
    data_name,
    digest_bytes,
    memo_hash_b64,
    normalize_amount,
    sha256_bytes,
    sha256_file,
    validate_balance_id,
    verify_escrow_records,
    verify_records,
)

DEST = "G" + "A" * 55  # placeholder destination for mocked records


class TestHashing(unittest.TestCase):
    def test_sha256_bytes_known_vector(self):
        self.assertEqual(
            sha256_bytes(b"hello stellar"),
            hashlib.sha256(b"hello stellar").hexdigest(),
        )

    def test_sha256_file_matches_bytes(self):
        payload = b"delivery content\n" * 5000
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(payload)
            path = fh.name
        try:
            self.assertEqual(sha256_file(path), sha256_bytes(payload))
        finally:
            os.unlink(path)

    def test_digest_bytes_round_trip(self):
        digest = sha256_bytes(b"x")
        self.assertEqual(digest_bytes(digest).hex(), digest)
        self.assertEqual(len(digest_bytes(digest)), 32)

    def test_digest_bytes_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            digest_bytes("zz")
        with self.assertRaises(ValueError):
            digest_bytes("abcd")  # too short


class TestMemoAndNames(unittest.TestCase):
    def test_memo_hash_b64_is_horizon_form(self):
        digest = sha256_bytes(b"memo")
        self.assertEqual(
            memo_hash_b64(digest),
            base64.b64encode(bytes.fromhex(digest)).decode(),
        )

    def test_data_name(self):
        self.assertEqual(data_name("INV-001"), "delivery:INV-001")
        with self.assertRaises(ValueError):
            data_name("  ")
        with self.assertRaises(ValueError):
            data_name("x" * 100)

    def test_normalize_amount(self):
        self.assertEqual(normalize_amount("12.5000000"), "12.5")
        self.assertEqual(normalize_amount("1"), "1")
        for bad in ("0", "-3", "abc", "0.12345678"):
            with self.assertRaises(ValueError):
                normalize_amount(bad)


def _mock_records(digest, amount="12.5", dest=DEST, memo_digest=None, successful=True):
    tx = {
        "successful": successful,
        "memo_type": "hash",
        "memo": memo_hash_b64(memo_digest or digest),
    }
    ops = [{
        "type": "payment",
        "asset_type": "native",
        "amount": amount,
        "to": dest,
    }]
    return tx, ops


class TestVerifyRecords(unittest.TestCase):
    def setUp(self):
        self.digest = sha256_bytes(b"final delivery")

    def test_all_checks_pass(self):
        tx, ops = _mock_records(self.digest)
        result = verify_records(
            tx, ops, expected_digest=self.digest,
            expected_destination=DEST, expected_amount="12.5")
        self.assertTrue(result.ok, result.summary())

    def test_wrong_memo_fails(self):
        tx, ops = _mock_records(self.digest, memo_digest=sha256_bytes(b"other"))
        result = verify_records(
            tx, ops, expected_digest=self.digest,
            expected_destination=DEST, expected_amount="12.5")
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["memo_matches_delivery_hash"])

    def test_wrong_amount_and_destination_fail(self):
        tx, ops = _mock_records(self.digest, amount="1", dest="G" + "B" * 55)
        result = verify_records(
            tx, ops, expected_digest=self.digest,
            expected_destination=DEST, expected_amount="12.5")
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["payment_amount_and_destination"])

    def test_failed_transaction_fails(self):
        tx, ops = _mock_records(self.digest, successful=False)
        result = verify_records(
            tx, ops, expected_digest=self.digest,
            expected_destination=DEST, expected_amount="12.5")
        self.assertFalse(result.ok)


BALANCE_ID = "00000000" + "ab" * 32


def _mock_escrow_records(digest, amount="5", claimant=DEST,
                         balance_id=BALANCE_ID, claim_balance_id=None,
                         lock_memo_digest=None, claim_memo_digest=None,
                         lock_successful=True, claim_successful=True):
    lock_tx = {
        "successful": lock_successful,
        "memo_type": "hash",
        "memo": memo_hash_b64(lock_memo_digest or digest),
    }
    lock_ops = [{
        "type": "create_claimable_balance",
        "asset": "native",  # Horizon field name (not asset_type)
        "amount": amount,
        "balance_id": balance_id,
        "claimants": [{"destination": claimant, "predicate": {"unconditional": True}}],
    }]
    claim_tx = {
        "successful": claim_successful,
        "memo_type": "hash",
        "memo": memo_hash_b64(claim_memo_digest or digest),
    }
    claim_ops = [{
        "type": "claim_claimable_balance",
        "balance_id": claim_balance_id or balance_id,
    }]
    return lock_tx, lock_ops, claim_tx, claim_ops


class TestEscrow(unittest.TestCase):
    def setUp(self):
        self.digest = sha256_bytes(b"escrow delivery")

    def _verify(self, records, **overrides):
        kwargs = dict(expected_digest=self.digest, expected_claimant=DEST,
                      expected_amount="5")
        kwargs.update(overrides)
        return verify_escrow_records(*records, **kwargs)

    def test_validate_balance_id(self):
        self.assertEqual(validate_balance_id(BALANCE_ID.upper()), BALANCE_ID)
        for bad in ("zz", "ab" * 32, "00000001" + "ab" * 32, BALANCE_ID + "00"):
            with self.assertRaises(ValueError):
                validate_balance_id(bad)

    def test_escrow_all_checks_pass(self):
        result = self._verify(_mock_escrow_records(self.digest))
        self.assertTrue(result.ok, result.summary())

    def test_escrow_explicit_balance_id_passes(self):
        result = self._verify(_mock_escrow_records(self.digest),
                              expected_balance_id=BALANCE_ID)
        self.assertTrue(result.ok, result.summary())

    def test_escrow_wrong_claim_balance_fails(self):
        records = _mock_escrow_records(
            self.digest, claim_balance_id="00000000" + "cd" * 32)
        result = self._verify(records)
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["claim_references_escrow_balance"])

    def test_escrow_wrong_claimant_and_amount_fail(self):
        records = _mock_escrow_records(
            self.digest, amount="1", claimant="G" + "B" * 55)
        result = self._verify(records)
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["escrow_amount_and_claimant"])

    def test_escrow_wrong_memos_fail(self):
        other = sha256_bytes(b"other file")
        records = _mock_escrow_records(
            self.digest, lock_memo_digest=other, claim_memo_digest=other)
        result = self._verify(records)
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["lock_memo_matches_delivery_hash"])
        self.assertFalse(result.checks["claim_memo_matches_delivery_hash"])

    def test_escrow_failed_claim_fails(self):
        records = _mock_escrow_records(self.digest, claim_successful=False)
        result = self._verify(records)
        self.assertFalse(result.ok)
        self.assertFalse(result.checks["claim_transaction_successful"])


if __name__ == "__main__":
    unittest.main()
