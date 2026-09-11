#!/usr/bin/env python3
"""Regenerate the golden vectors in this directory.

The logic here was copied from the dashboard generators
(faynoSync-dashboard/src/components/settings/tuf/generate*.ts) while they were
still in production, so the Go implementation can be proven byte-identical to
what those scripts produced. The generators have since been removed.

    python3 testdata/gen_golden.py
"""

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from securesystemslib.formats import encode_canonical

HERE = Path(__file__).resolve().parent

SCHEMES = {
    "ed25519": "ed25519",
    "rsa": "rsassa-pss-sha256",
    "ecdsa": "ecdsa-sha2-nistp256",
}

# Deliberately mixed: nested objects, arrays, integers, null, booleans and
# characters that canonical JSON has to escape.
SIGNED = {
    "_type": "root",
    "spec_version": "1.0.31",
    "version": 7,
    "expires": "2027-01-02T03:04:05Z",
    "consistent_snapshot": True,
    "custom": {"note": 'quote " and backslash \\', "empty": None, "nested": [1, 2, 3]},
    "roles": {
        "root": {"keyids": ["bbb", "aaa"], "threshold": 2},
        "targets": {"keyids": ["ccc"], "threshold": 1},
    },
}


def public_value(private_key, algorithm):
    pub = private_key.public_key()
    if algorithm == "ed25519":
        return pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")


def key_id(algorithm, public):
    key_dict = {
        "keytype": algorithm,
        "scheme": SCHEMES[algorithm],
        "keyval": {"public": public},
    }
    canonical = encode_canonical(key_dict)
    if not isinstance(canonical, bytes):
        canonical = canonical.encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign(private_key, algorithm, payload):
    if algorithm == "ed25519":
        return private_key.sign(payload).hex()
    if algorithm == "rsa":
        return private_key.sign(
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=hashes.SHA256().digest_size,
            ),
            hashes.SHA256(),
        ).hex()
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256())).hex()


def generate(algorithm):
    if algorithm == "ed25519":
        return ed25519.Ed25519PrivateKey.generate()
    if algorithm == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    return ec.generate_private_key(ec.SECP256R1())


def main():
    canonical = encode_canonical(SIGNED)
    if not isinstance(canonical, bytes):
        canonical = canonical.encode("utf-8")

    (HERE / "signed.json").write_bytes(json.dumps(SIGNED, indent=2).encode() + b"\n")
    (HERE / "signed.canonical").write_bytes(canonical)

    golden = {}
    for algorithm in SCHEMES:
        private_key = generate(algorithm)
        public = public_value(private_key, algorithm)

        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        (HERE / f"{algorithm}.pem").write_bytes(pem)

        golden[algorithm] = {
            "keytype": algorithm,
            "scheme": SCHEMES[algorithm],
            "public": public,
            "key_id": key_id(algorithm, public),
            "signature": sign(private_key, algorithm, canonical),
        }

    (HERE / "golden.json").write_bytes(json.dumps(golden, indent=2).encode() + b"\n")
    print("wrote", HERE)


if __name__ == "__main__":
    main()
