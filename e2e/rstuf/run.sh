#!/usr/bin/env bash
# tuf-kms against a live RSTUF: every key operation, checked by tuf-kms itself
# and by a real TUF client downloading artifacts.
#
#   e2e/rstuf/run.sh          run and tear the stack down
#   KEEP=1 e2e/rstuf/run.sh   leave the stack and e2e/.work/rstuf for debugging

source "$(cd "$(dirname "$0")" && pwd)/../lib.sh"

work_dir=$repo_root/e2e/.work/rstuf
kms_dir=$work_dir/kms
compose_file=$repo_root/e2e/rstuf/compose.yml
api_url=http://localhost:18000
metadata_url=http://localhost:18001
pinned_root=$work_dir/pinned-root.json
client_metadata_url=$metadata_url
client_targets_url=http://localhost:18002
external_key_uri=file2:/external/online.pem

compose() {
  E2E_WORK_DIR=$work_dir docker compose -f "$compose_file" "$@"
}

cleanup() {
  if [ "${KEEP:-}" = 1 ]; then
    printf '\nKEEP=1: stack still running, work dir %s\n' "$work_dir"
    return
  fi
  compose down -v >/dev/null 2>&1 || true
}

# POSTs a JSON file to the RSTUF API and waits for the task it starts.
rstuf_post_and_wait() {
  local path=$1 file=$2 response task_id state waited=0
  response=$(curl -sf -X POST "$api_url/$path" -H 'Content-Type: application/json' -d @"$file") ||
    fail "POST $path with $file"
  task_id=$(jq -r '.data.task_id' <<<"$response")
  [ -n "$task_id" ] && [ "$task_id" != null ] || fail "POST $path started no task: $response"

  while :; do
    response=$(curl -sf "$api_url/api/v1/task/?task_id=$task_id") || fail "task $task_id"
    state=$(jq -r '.data.state' <<<"$response")
    case $state in
      SUCCESS) break ;;
      FAILURE | ERRORED | REVOKED) fail "task $task_id for $path: $response" ;;
    esac
    [ "$waited" -lt 300 ] || fail "task $task_id for $path still $state after 300s"
    sleep 1
    waited=$((waited + 1))
  done
  [ "$(jq -r '.data.result.status' <<<"$response")" = true ] || fail "task $task_id for $path failed: $response"
  task_details=$(jq -c '.data.result.details' <<<"$response")
}

# What an operator does with the output of a root rotation or renewal: the root
# first, then each signature, the last one completing the update.
submit_root_update() {
  local signature
  rstuf_post_and_wait api/v1/metadata/ "$kms_dir/out/root-metadata.json"
  assert_contains "$task_details" "pending signatures" "RSTUF holds the new root until it is signed"
  for signature in "$kms_dir"/out/signatures/*.json; do
    rstuf_post_and_wait api/v1/metadata/sign "$signature"
  done
  assert_contains "$task_details" "Metadata update finished" "the last signature completed the update"
}

# Registers an artifact's length and sha256 with RSTUF and serves the file.
publish_artifact() {
  local path=$1 size=$2 file=$work_dir/files/$1
  random_file "$file" "$size"
  jq -n --arg path "$path" --argjson length "$(file_size "$file")" --arg sha256 "$(file_sha256 "$file")" \
    '{artifacts: [{path: $path, info: {length: $length, hashes: {sha256: $sha256}}}]}' \
    >"$work_dir/artifact-request.json"
  rstuf_post_and_wait api/v1/artifacts/ "$work_dir/artifact-request.json"
  assert_contains "$task_details" "\"$path\"" "RSTUF published $path"
}

assert_online_roles_signed_by() {
  local key_id=$1 role
  for role in timestamp snapshot targets; do
    assert_equal "$(signer_of "$role")" "$key_id" "$role is signed by ${key_id:0:16}"
  done
}

trap cleanup EXIT

log_step "Prepare: build tuf-kms, install the go-tuf client, start RSTUF"
rm -rf "$work_dir/kms" "$work_dir/files" "$work_dir/external-keys" "$work_dir/carried-trust" "$work_dir"/*client*
mkdir -p "$kms_dir/keys/online" "$work_dir/files" "$work_dir/external-keys"
build_tuf_kms
install_tuf_client
compose down -v >/dev/null 2>&1 || true
compose up -d --quiet-pull
log_info "images: $(compose config --images | sort -u | paste -sd' ' -)"
wait_until 120 "RSTUF API" curl -sf "$api_url/api/v1/bootstrap/"

log_step "Bootstrap: root keys, one online key, hash bins"
tuf_kms init --server rstuf --metadata-url "$metadata_url" --api-url "$api_url"
tuf_kms bootstrap generate --bins 16
assert_equal "$(keystore_ids root active | tr ',' '\n' | grep -c .)" 2 "two root keys generated"
online_key=$(keystore_ids online active)
assert_not_equal "$online_key" "" "one online key generated"
# a bootstrap has nothing trusted yet, so verify checks root against itself
tuf_kms verify
cp "$kms_dir/trust/root.json" "$pinned_root"

log_step "Submit the bootstrap and reconcile"
rstuf_post_and_wait api/v1/bootstrap/ "$kms_dir/out/bootstrap-payload.json"
assert_contains "$task_details" "Bootstrap finished" "RSTUF finished the bootstrap"
tuf_kms fetch
assert_contains "$command_output" "Keystore matches the repository" "keystore matches RSTUF"
assert_online_roles_signed_by "$online_key"
# the payload is live, so the copy of the online key in out/ must be gone
assert_file_missing "$kms_dir/out/online-keys" "fetch cleared out/ after the bootstrap"

log_step "Clients: publish artifacts and download them"
publish_artifact demo/app-1.0.0.tar.gz 100000
publish_artifact demo/app-1.0.1.tar.gz 200000
download_as_fresh_client demo/app-1.0.0.tar.gz
download_as_existing_client demo/app-1.0.0.tar.gz
download_as_existing_client demo/app-1.0.1.tar.gz

log_step "Control: the client must reject artifacts that do not match the metadata"
publish_artifact demo/tampered-length.bin 1000
printf 'evil' >>"$work_dir/files/demo/tampered-length.bin"
download_must_be_rejected demo/tampered-length.bin "length"
publish_artifact demo/tampered-hash.bin 1000
random_file "$work_dir/files/demo/tampered-hash.bin" 1000
download_must_be_rejected demo/tampered-hash.bin "hash verification failed"

log_step "Rotate the online key: one new key for every online role"
root_expiry_before=$(root_expires)
tuf_kms rotate online --yes
new_online_key=$(keystore_ids online pending)
assert_not_equal "$new_online_key" "" "new online key is pending"
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids online active)" "$new_online_key" "new online key is active"
assert_equal "$(keystore_ids online retired)" "$online_key" "old online key is retired"
assert_contains "$command_output" "Delete these from ONLINE_KEY_DIR" "fetch names the old key file to delete"
# the worker re-signs everything with the new key on its own
assert_online_roles_signed_by "$new_online_key"
assert_equal "$(root_expires)" "$root_expiry_before" "root expiry kept to the second"
online_key=$new_online_key

log_step "Clients after the online rotation"
download_as_fresh_client demo/app-1.0.1.tar.gz
download_as_existing_client demo/app-1.0.0.tar.gz
publish_artifact demo/app-1.0.2.tar.gz 50000
download_as_existing_client demo/app-1.0.2.tar.gz

log_step "Rotate root: signed by the old and the new root keys"
old_root_keys=$(keystore_ids root active)
tuf_kms rotate root --yes
tuf_kms verify
assert_contains "$command_output" "all signatures verify  (4 of 4)" "rotation carries old and new root signatures"
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids root retired)" "$old_root_keys" "old root keys are retired"
assert_not_equal "$(keystore_ids root active)" "$old_root_keys" "new root keys are active"
assert_online_roles_signed_by "$online_key"
assert_equal "$(root_expires)" "$root_expiry_before" "root expiry kept to the second"
download_as_fresh_client demo/app-1.0.2.tar.gz
download_as_existing_client demo/app-1.0.1.tar.gz

log_step "Renew root: new version and expiry, same keys"
version_before=$(root_version)
tuf_kms renew root --expires 300 --yes
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_equal "$(root_version)" "$((version_before + 1))" "root version went up by one"
assert_not_equal "$(root_expires)" "$root_expiry_before" "root expiry moved"
# nothing was promoted, the live root is the only sign the submission is spent
assert_file_missing "$kms_dir/out/root-metadata.json" "fetch cleared out/ after the renewal"
download_as_existing_client demo/app-1.0.0.tar.gz

log_step "An abandoned online rotation is superseded by the next one"
tuf_kms rotate online --yes
abandoned_key=$(keystore_ids online pending)
tuf_kms rotate online --yes
assert_contains "$command_output" "Discarding key ${abandoned_key:0:16}" "the second rotation discards the first one's key"
online_key=$(keystore_ids online pending)
assert_not_equal "$online_key" "$abandoned_key" "a fresh online key is pending"
assert_file_missing "$kms_dir/keys/online/$abandoned_key" "the abandoned key file is gone"
assert_equal "$(ls "$kms_dir/out/online-keys")" "$online_key" "out/ offers only the new key"
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids online active)" "$online_key" "the second rotation's key is live"
assert_online_roles_signed_by "$online_key"

log_step "Root with three keys and threshold two"
old_root_keys=$(keystore_ids root active)
tuf_kms rotate root --keys 3 --threshold 2 --yes
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids root active | tr ',' '\n' | grep -c .)" 3 "three root keys are active"
assert_equal "$(jq '.thresholds.root' "$kms_dir/keystore.json")" 2 "root threshold is two"
download_as_existing_client demo/app-1.0.2.tar.gz

log_step "A lost root key file: the other two still reach the threshold"
lost_key=$(jq -r '[.keys[] | select(.role == "root" and .status == "active")][0].key_id' "$kms_dir/keystore.json")
rm "$kms_dir/keys/root/$lost_key"
# rotating root is how the lost key gets replaced
tuf_kms rotate root --yes
assert_contains "$command_output" "${lost_key:0:16}" "the missing key is named"
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_contains "$(keystore_ids root retired)" "$lost_key" "the lost key is retired"
download_as_fresh_client demo/app-1.0.2.tar.gz

log_step "Air-gapped: root rotated from a carried copy of trust/, repository unreachable"
cp -R "$kms_dir/trust" "$work_dir/carried-trust"
compose stop metadata >/dev/null 2>&1
tuf_kms rotate root --yes --trust-dir "$work_dir/carried-trust"
compose start metadata >/dev/null 2>&1
wait_until 30 "public metadata" curl -sf "$metadata_url/timestamp.json"
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids root active | tr ',' '\n' | grep -c .)" 3 "three fresh root keys are active"
download_as_existing_client demo/app-1.0.1.tar.gz

log_step "Move the online key out of tuf-kms's hands (KMS stand-in: file2:)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work_dir/external-keys/online.pem" 2>/dev/null
openssl pkey -in "$work_dir/external-keys/online.pem" -pubout -out "$work_dir/online.pub.pem"
chmod 644 "$work_dir/external-keys/online.pem"
tuf_kms rotate online --yes --online-key-uri "$external_key_uri" --online-public-key "$work_dir/online.pub.pem"
assert_contains "$command_output" "signs through $external_key_uri" "the steps name the key URI instead of a file to copy"
external_key=$(keystore_ids online pending)
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids online active)" "$external_key" "external key is active"
assert_online_roles_signed_by "$external_key"
tuf_kms keys list
assert_contains "$command_output" "$external_key_uri" "keys list shows where the key lives"
publish_artifact demo/app-1.0.3.tar.gz 30000
download_as_existing_client demo/app-1.0.3.tar.gz

log_step "Back to a generated online key"
tuf_kms rotate online --yes
online_key=$(keystore_ids online pending)
submit_root_update
tuf_kms fetch
assert_contains "$command_output" "Disable these keys in their KMS" "fetch asks to disable the retired external key"
assert_contains "$command_output" "$external_key_uri" "fetch names the retired external key"
assert_online_roles_signed_by "$online_key"
download_as_fresh_client demo/app-1.0.3.tar.gz

log_step "Prune: private keys of retired keys go, the record stays"
tuf_kms keys prune --yes
assert_equal "$(ls "$kms_dir/keys/online")" "$online_key" "only the active online key file is left"
assert_equal "$(ls "$kms_dir/keys/root" | sort | paste -sd, -)" "$(keystore_ids root active)" "only the active root key files are left"
assert_equal "$(jq '[.keys[] | select(.status == "retired" and .file != "")] | length' "$kms_dir/keystore.json")" 0 "no retired key keeps a private key file"
assert_not_equal "$(keystore_ids root retired)" "" "retired keys stay on record"

log_step "Commands of the other server are refused"
expect_failure "rotate role is faynoSync's" "$work_dir/bin/tuf-kms" --dir "$kms_dir" rotate role snapshot
expect_failure "hash bins have no keys of their own" "$work_dir/bin/tuf-kms" --dir "$kms_dir" rotate delegated bins-0
expect_failure "import reads faynoSync's Python key files" "$work_dir/bin/tuf-kms" --dir "$kms_dir" import keys.json
expect_failure "a keystore cannot move to faynoSync" \
  "$work_dir/bin/tuf-kms" --dir "$kms_dir" init --force --server faynosync --app demo --admin admin

printf '\nPASS: tuf-kms on RSTUF, %d steps\n' "$step_number"
