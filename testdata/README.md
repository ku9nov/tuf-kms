# testdata

Fixed test vectors. Nothing here is a credential.

`ed25519.pem`, `rsa.pem`, `ecdsa.pem` are throwaway private keys generated once by
`gen_golden.py` for this directory. They sign one hardcoded document
(`signed.json`) and nothing else. They were never used by faynoSync, never
uploaded anywhere, and guard nothing — any scanner hit on them is a false
positive.

They are committed on purpose and must not be regenerated casually: `golden.json`
holds the key IDs and signatures these exact keys produce, taken from the
dashboard generators while those were still in production. Regenerating the keys
would rewrite the expected values too, leaving the test suite self-consistent and
worthless — it would stop proving that Go still matches the original Python.

Scanners are told to skip this directory in `.gitleaks.toml` and
`.gitguardian.yaml` at the repository root.

| file | what it is |
| --- | --- |
| `*.pem` | fixture private keys, one per algorithm |
| `signed.json` | the document every fixture signature covers |
| `signed.canonical` | its expected canonical-JSON encoding |
| `golden.json` | expected key IDs and signatures |
| `gen_golden.py` | regenerates all of the above |
| `verify_go_output.py` | verifies Go output with `cryptography` + `securesystemslib` |
