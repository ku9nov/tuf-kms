# Changelog

## 0.2.0

RSTUF support, and faynoSync 2.9.0's per-app online key directories.

- `init --server rstuf --api-url ...` — keystores for Repository Service for TUF; the server is fixed at `init` and recorded in `tuf-kms.yaml` and the keystore. Existing configs default to faynoSync
- RSTUF: `bootstrap generate --bins --bins-expiration` (one online key, hash bin delegations), `rotate online`; the steps print the `curl` calls for the RSTUF API
- RSTUF: the online key can live in a KMS — `--online-key-uri awskms:...|gcpkms:...` with `--online-public-key` on `bootstrap generate` and `rotate online`; `fetch` names retired KMS keys to disable
- Commands, flags and imports of the other server are refused instead of producing payloads it cannot use
- faynoSync: online keys are copied into `ONLINE_KEY_DIR/<admin>/<app>/` (faynoSync 2.9.0+ signs an app only with keys from its own directory)
- faynoSync: default delegation paths include `sparkle/<admin>/<app>/*`
- `rotate` keeps root's current expiry to the second unless `--root-expires` is given, and refuses to carry over an expired one
- `rotate root` warns about a missing root key file and proceeds while the remaining keys meet the threshold
- `verify` checks a bootstrap payload against the root it defines, and accepts RSTUF's root update wrapper
- `TUF_KMS_API_URL` overrides `api_url`
- Live e2e suites against RSTUF and faynoSync (`e2e/`), checked by the go-tuf client; both run in CI (faynoSync pinned to v2.9.0)

## 0.1.0

Initial release.

- `init` / `import` — start a working directory, or adopt what the Python scripts left behind
- `bootstrap generate` — keys and payload for a new application
- `rotate root|role|delegated`, `renew root` — key and expiry rotation
- `verify`, `fetch` — verify the repository and reconcile the keystore against it
- `keys prune` — drop private keys of retired entries
