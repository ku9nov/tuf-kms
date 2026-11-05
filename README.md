# tuf-kms

TUF key and metadata management for server-hosted TUF repositories:
[faynoSync](https://github.com/ku9nov/faynoSync) and
[Repository Service for TUF (RSTUF)](https://github.com/repository-service-tuf/repository-service-tuf).
The server holds the online keys and signs the online roles; root keys stay with
you, and tuf-kms generates them, rotates them and tracks which key is live.

It does the crypto locally and writes the files to submit: pasted into the
faynoSync dashboard, or posted to the RSTUF API with the `curl` commands it
prints. It never talks to an admin API itself and never sees an API token.
Its only network access is a read-only TUF refresh of the public metadata.

## Install

```
go install github.com/ku9nov/tuf-kms@latest
```

Or grab a binary from the releases page.

## Set up

The server is chosen once, at `init`, and recorded in `tuf-kms.yaml` and in the
keystore. A keystore cannot move to the other server: faynoSync gives every
online role its own keys, RSTUF signs all of them with one.

faynoSync (the default when `--server` is left out):

```
tuf-kms init \
  --app myapp \
  --admin admin \
  --key-type ed25519 \
  --metadata-url https://s3.example.com/tuf_metadata
```

Coming from the Python scripts? Import what you already have:

```
tuf-kms import key_info_myapp_admin.json
```

RSTUF is covered in [its own section](#rstuf).

## New application

```
tuf-kms bootstrap generate
```

Then copy `out/online-keys/*` into `ONLINE_KEY_DIR/<admin>/<app>/` on the server (faynoSync
signs an app only with keys from its own directory) and paste
`out/bootstrap-payload.json` into the dashboard's Bootstrap panel.

## Rotate keys

```
tuf-kms rotate root
tuf-kms rotate role targets          # or snapshot, timestamp
tuf-kms rotate delegated default
```

Every rotation publishes a new root version, so every rotation carries a root
expiry. `--root-expires` sets it; left out, root keeps the expiry it has. No
other role's lifetime is settable here — the server recomputes those from its
own settings each time it re-signs.

To push root's expiry out without replacing any key:

```
tuf-kms renew root --expires 364
```

Each command prints exactly what to paste where. Check the result first:

```
tuf-kms verify
```

Once the dashboard reports the update finished:

```
tuf-kms fetch
```

`fetch` re-verifies the repository and reconciles the keystore against it: new
keys go from `pending` to `active`, the keys they replaced become `retired`,
thresholds are re-read, and anything that still does not line up is reported —
keys the repository trusts that this keystore has never seen, or active keys it
no longer trusts. Nothing is promoted until the repository actually serves the
new keys, so a submission that failed halfway cannot leave the keystore lying.

Once a submission is live, `fetch` names the replaced online keys to delete from
`ONLINE_KEY_DIR` on the server and clears `out/`, which by then holds a spent
submission and private keys with no reason to stay on disk.

Retired keys keep their keystore entry as an audit trail, but their private keys
have no use left:

```
tuf-kms keys prune
```

## RSTUF

```
tuf-kms init \
  --server rstuf \
  --metadata-url http://localhost:8080 \
  --api-url http://localhost
tuf-kms bootstrap generate            # --bins 256 --bins-expiration 1
```

`metadata_url` is where RSTUF publishes metadata (no `/<admin>/<app>/` suffix),
`api_url` the base of its REST API. The bootstrap generates the root keys and
one online key. Root lists that key for timestamp, snapshot and targets with
`x-rstuf-online-key-uri: fn:<key id>`, which is how the worker finds the private
key in its `ONLINE_KEY_DIR`. Targets delegate to hash bins signed by the same
key, the layout RSTUF's own ceremony sets up by default.

Copy `out/online-keys/*` into the worker's `ONLINE_KEY_DIR` with the file names
unchanged, then run the `curl` commands the bootstrap prints.

Rotations:

```
tuf-kms rotate online                 # timestamp, snapshot, targets and bins at once
tuf-kms rotate root
tuf-kms renew root --expires 364
```

`rotate role` and `rotate delegated` do not apply: there is one online key and
the bins have none of their own. RSTUF takes the new root first and the
signatures one at a time, each answered with a task to poll; the commands print
the exact `curl` calls. After an online key rotation the worker re-signs every
online role itself, so there is no extra step.

The online key can live in a KMS instead of `ONLINE_KEY_DIR`. tuf-kms never
talks to the KMS: it takes the signer URI the worker should use and the public
key to list in root, and generates nothing.

```
aws kms get-public-key --key-id <key ARN> --query PublicKey --output text \
  | base64 -d | openssl pkey -pubin -inform DER -out online.pub.pem
tuf-kms rotate online --online-key-uri awskms:<key ARN> --online-public-key online.pub.pem
```

`bootstrap generate` takes the same two flags. The key has to be ECDSA P-256,
RSA (signed with RSASSA-PSS SHA-256) or Ed25519; AWS KMS has no Ed25519. The
worker needs `kms:Sign` on that key and nothing else, passed as
`RSTUF_AWS_ACCESS_KEY_ID`, `RSTUF_AWS_SECRET_ACCESS_KEY` and
`RSTUF_AWS_DEFAULT_REGION` (or `RSTUF_GOOGLE_APPLICATION_CREDENTIALS` for
`gcpkms:`). Once such a key is retired, `fetch` names it to disable in the KMS.

`fetch` verifies timestamp, snapshot and targets through a full TUF refresh. It
does not walk the hash bins: those are succinct delegations, not named roles.

## Air-gapped root keys

Run `tuf-kms fetch` where there is network, carry `trust/` to the machine that
holds the root keys, rotate there, carry `out/` back:

```
tuf-kms rotate root --trust-dir /media/usb/trust
```

## Layout

```
tuf-kms.yaml    server, app/admin (faynoSync), metadata URL, API URL (RSTUF), key type
keystore.json   which key belongs to which role, and its status
keys/root/      root keys, always encrypted
keys/online/    keys the server needs, unencrypted because it reads them directly
trust/          verified copy of the repository metadata
out/            what to submit to the server
```

Set `TUF_KMS_PASSPHRASE` to run unattended; otherwise the passphrase is asked for.

## Cross-checking the crypto

The dashboard no longer generates Python scripts, so this is the only implementation.
`make parity` keeps it honest against an independent one: it regenerates key IDs and
signatures with Go and verifies them with `cryptography` + `securesystemslib`.
`testdata/gen_golden.py` refreshes the fixed vectors the test suite compares against —
they were taken from the dashboard generators while those were still in production.
