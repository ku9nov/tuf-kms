#!/usr/bin/env python3
"""Check Go-produced key IDs and signatures with the Python stack.

    TUF_KMS_XCHECK_DIR=/tmp/xcheck go test ./internal/keys/ -run CrossCheck
    python3 testdata/verify_go_output.py /tmp/xcheck
"""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from securesystemslib.formats import encode_canonical

HERE = Path(__file__).resolve().parent


def canonical_bytes(obj):
    b = encode_canonical(obj)
    return b if isinstance(b, bytes) else b.encode("utf-8")


def main():
    bundle = Path(sys.argv[1])
    payload = canonical_bytes(json.loads((HERE / "signed.json").read_text()))
    golden = json.loads((bundle / "go_golden.json").read_text())

    ok = True
    for algorithm, g in golden.items():
        key_dict = {
            "keytype": g["keytype"],
            "scheme": g["scheme"],
            "keyval": {"public": g["public"]},
        }
        key_id = hashlib.sha256(canonical_bytes(key_dict)).hexdigest()
        if key_id != g["key_id"]:
            print(f"{algorithm}: KEY ID MISMATCH go={g['key_id']} python={key_id}")
            ok = False
            continue

        private_key = serialization.load_pem_private_key(
            (bundle / f"go_{algorithm}.pem").read_bytes(), password=None
        )
        public_key = private_key.public_key()
        signature = bytes.fromhex(g["signature"])

        try:
            if algorithm == "ed25519":
                public_key.verify(signature, payload)
            elif algorithm == "rsa":
                public_key.verify(
                    signature,
                    payload,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=hashes.SHA256().digest_size,
                    ),
                    hashes.SHA256(),
                )
            else:
                public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except Exception as exc:
            print(f"{algorithm}: SIGNATURE REJECTED: {exc}")
            ok = False
            continue

        print(f"{algorithm}: key id ok, signature ok")

    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
