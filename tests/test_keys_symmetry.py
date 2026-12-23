"""keys-symmetry: what counts as a deviation between did.json and jwks.json.

On 2026-12-09 did.json gained the verification method #principal, an ML-DSA-87
key published inline as publicKeyJwk. The check asked for a jwks.json entry under
every kid in did.json and failed every daily run from then on, although a
verifier that follows the DID document finds the key right there. These tests fix
both directions: an inline key is no deviation, and a method without a readable
key, or a kid that names two different keys, is one.

Standard library only: python3 -m unittest discover -s tests
"""
import base64
import json
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))

import artefact_check as ac  # noqa: E402

DID = "did:web:api.moltrust.ch"
# The multibase and the JWK form of one Ed25519 key, as published live.
KEY1_MULTIBASE = "z6MktwcfvxeKmXstWpyEr9wJkJE2xzzkpBkdCSghdvCzrqDC"
KEY1_X = "10czv0U5JiaS0TCXi4XcTdT_WT9_cLanQ17PRonisNs"


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def principal(pub=None):
    return {"id": f"{DID}#principal", "type": "JsonWebKey", "controller": DID,
            "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-87",
                             "pub": b64(bytes(2592)) if pub is None else pub}}


def ed25519(name, multibase=KEY1_MULTIBASE):
    return {"id": f"{DID}#{name}", "type": "Ed25519VerificationKey2020",
            "controller": DID, "publicKeyMultibase": multibase}


def jwk(name, x=KEY1_X):
    return {"kty": "OKP", "crv": "Ed25519", "kid": f"{DID}#{name}", "x": x}


def run(methods, keys):
    docs = {ac.DID_JSON: {"id": DID, "verificationMethod": methods,
                          "assertionMethod": [m["id"] for m in methods]},
            ac.JWKS_JSON: {"keys": keys}}
    found = []
    with mock.patch.object(ac, "fetch",
                           lambda url, timeout=20: (200, json.dumps(docs[url]).encode())):
        ac.check_keys_symmetry(found)
    return [d["what"] for d in found]


class Silence(unittest.TestCase):
    def test_inline_jwk_needs_no_jwks_entry(self):
        # The state of 2026-12-09, red until this change.
        self.assertEqual(run([principal()], []), [])

    def test_inline_hex_needs_no_jwks_entry(self):
        # #key-dilithium, in did.json since December 2026.
        method = {"id": f"{DID}#key-dilithium", "type": "DilithiumVerificationKey2026",
                  "controller": DID, "publicKeyHex": "ab" * 1952}
        self.assertEqual(run([method], []), [])

    def test_inline_multibase_needs_no_jwks_entry(self):
        self.assertEqual(run([ed25519("key-ed25519")], []), [])

    def test_same_key_in_both_documents(self):
        self.assertEqual(run([ed25519("key-1")], [jwk("key-1")]), [])


class Trigger(unittest.TestCase):
    def assert_no_key(self, method):
        self.assertEqual(run([method], []),
                         [f"kid in did.json without a JWK: {method['id']}"])

    def test_method_without_key_material(self):
        self.assert_no_key({"id": f"{DID}#bare", "type": "JsonWebKey", "controller": DID})

    def test_redacted_jwk_is_not_a_key(self):
        # 2026-12-09: a response filter wrote [REDACTED] into the published key.
        pub = b64(bytes(2592))
        self.assert_no_key(principal(pub[:100] + "[REDACTED]" + pub[140:]))

    def test_shortened_jwk_is_not_a_key(self):
        self.assert_no_key(principal(b64(bytes(2500))))

    def test_unreadable_multibase_is_not_a_key(self):
        self.assert_no_key(ed25519("broken", KEY1_MULTIBASE[:-4]))
        self.assert_no_key(ed25519("broken", "z0OIl"))

    def test_odd_hex_is_not_a_key(self):
        self.assert_no_key({"id": f"{DID}#hex", "type": "DilithiumVerificationKey2026",
                            "controller": DID, "publicKeyHex": "abc"})

    def test_one_kid_two_keys(self):
        self.assertEqual(run([ed25519("key-1")], [jwk("key-1", b64(bytes(32)))]),
                         [f"did.json and jwks.json name different keys for kid: {DID}#key-1"])

    def test_jwk_without_a_verification_method(self):
        self.assertEqual(run([], [jwk("orphan")]),
                         [f"kid in jwks.json without a verification method: {DID}#orphan"])


if __name__ == "__main__":
    unittest.main()
