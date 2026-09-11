# tuf-kms

TUF key and metadata management for [faynoSync](https://github.com/ku9nov/faynoSync),
replacing the Python scripts the dashboard generates.

It does the crypto locally and writes files you paste into the dashboard.
It never talks to the faynoSync admin API and never sees `FAYNOSYNC_TOKEN`.
Its only network access is a read-only TUF refresh of the public metadata.

## Install

```
go install github.com/ku9nov/tuf-kms@latest
```

Or grab a binary from the releases page.

## Set up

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

## New application

```
tuf-kms bootstrap generate
```

Then copy `out/online-keys/*` into `ONLINE_KEY_DIR` on the server and paste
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

## Air-gapped root keys

Run `tuf-kms fetch` where there is network, carry `trust/` to the machine that
holds the root keys, rotate there, carry `out/` back:

```
tuf-kms rotate root --trust-dir /media/usb/trust
```

## Layout

```
tuf-kms.yaml    app, admin, metadata URL, key type
keystore.json   which key belongs to which role, and its status
keys/root/      root keys, always encrypted
keys/online/    keys the server needs, unencrypted because it reads them directly
trust/          verified copy of the repository metadata
out/            what to paste into the dashboard
```

Set `TUF_KMS_PASSPHRASE` to run unattended; otherwise the passphrase is asked for.

## Cross-checking the crypto

The dashboard no longer generates Python scripts, so this is the only implementation.
`make parity` keeps it honest against an independent one: it regenerates key IDs and
signatures with Go and verifies them with `cryptography` + `securesystemslib`.
`testdata/gen_golden.py` refreshes the fixed vectors the test suite compares against —
they were taken from the dashboard generators while those were still in production.
