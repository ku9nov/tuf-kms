# e2e

tuf-kms against live servers, checked by a real TUF client.

Needs: Docker with Compose v2.23+, Go, jq, curl, openssl.

```sh
# RSTUF (ports 18000-18002)
e2e/rstuf/run.sh

# faynoSync (ports 19000, 19002), image ku9nov/faynosync:latest
e2e/faynosync/run.sh

# pin the faynoSync image (2.9.0+: online keys under ONLINE_KEY_DIR/<admin>/<app>)
FAYNOSYNC_IMAGE=ku9nov/faynosync:v2.9.0 e2e/faynosync/run.sh

# faynoSync built from a local checkout (no pull)
docker build --target runtime -t faynosync:e2e-local ~/work-project/faynoSync
FAYNOSYNC_IMAGE=faynosync:e2e-local FAYNOSYNC_PULL=0 e2e/faynosync/run.sh

# pin RSTUF images
RSTUF_API_VERSION=v1.0.1 RSTUF_WORKER_VERSION=v1.0.2 e2e/rstuf/run.sh

# keep the stack and e2e/.work/<server> after the run, for debugging
KEEP=1 e2e/rstuf/run.sh

# tear down a kept stack
docker compose -f e2e/rstuf/compose.yml down -v
docker compose -f e2e/faynosync/compose.yml down -v
```

Exit code 0 and `PASS` on the last line mean every step passed; the first
failed check prints `FAIL:` and stops the run.
