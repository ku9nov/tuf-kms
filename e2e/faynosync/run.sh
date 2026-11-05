#!/usr/bin/env bash
# tuf-kms against a live faynoSync: every key operation, checked by tuf-kms
# itself and by a real TUF client downloading artifacts.
#
#   e2e/faynosync/run.sh          run and tear the stack down
#   KEEP=1 e2e/faynosync/run.sh   leave the stack and e2e/.work/faynosync for debugging
#   FAYNOSYNC_IMAGE=ku9nov/faynosync:v2.9.0 e2e/faynosync/run.sh   pin the server (2.9.0+)
#   FAYNOSYNC_IMAGE=faynosync:local FAYNOSYNC_PULL=0 e2e/faynosync/run.sh   local build

source "$(cd "$(dirname "$0")" && pwd)/../lib.sh"

work_dir=$repo_root/e2e/.work/faynosync
kms_dir=$work_dir/kms
compose_file=$repo_root/e2e/faynosync/compose.yml
api_url=http://localhost:19000
public_url=http://localhost:19002
app_name=demo
admin_name=admin
admin_password=e2e-only-password
pinned_root=$work_dir/pinned-root.json
client_metadata_url=$public_url/tuf_metadata/$admin_name/$app_name
client_targets_url=$public_url

export E2E_WORK_DIR=$work_dir E2E_UID E2E_GID
E2E_UID=$(id -u)
E2E_GID=$(id -g)
export E2E_S3_ACCESS_KEY=GK000000000000000000000e2e
export E2E_S3_SECRET_KEY=0000000000000000000000000000000000000000000000000000000000000e2e

compose() {
  docker compose -f "$compose_file" "$@"
}

garage() {
  compose exec -T s3 /garage "$@" 2>/dev/null
}

cleanup() {
  if [ "${KEEP:-}" = 1 ]; then
    printf '\nKEEP=1: stack still running, work dir %s\n' "$work_dir"
    return
  fi
  compose down -v >/dev/null 2>&1 || true
}

# What faynoSync's compose image does at start: one-node layout, the two
# buckets, the access key, and website hosting for the public one.
prepare_garage() {
  local node bucket
  wait_until 60 "Garage" garage status
  node=$(garage status | awk '$1 ~ /^[0-9a-f]{16}$/ { print $1; exit }')
  garage layout assign -z dc1 -c 1G "$node" >/dev/null
  garage layout apply --version 1 >/dev/null
  garage key import --yes -n e2e "$E2E_S3_ACCESS_KEY" "$E2E_S3_SECRET_KEY" >/dev/null
  for bucket in public private; do
    garage bucket create "$bucket" >/dev/null
    garage bucket allow --read --write --owner "$bucket" --key "$E2E_S3_ACCESS_KEY" >/dev/null
  done
  garage bucket website --allow public >/dev/null
}

# Calls the faynoSync API as the admin; api_status and api_body hold the answer.
faynosync_api() {
  local method=$1 path=$2
  shift 2
  api_body=$(curl -s -X "$method" -w '\n%{http_code}' -H "Authorization: Bearer ${jwt_token:-}" "$api_url/$path" "$@")
  api_status=${api_body##*$'\n'}
  api_body=${api_body%$'\n'*}
}

faynosync_post_json() {
  faynosync_api POST "$1" -H 'Content-Type: application/json' -d @"$2"
  case $api_status in 2??) ;; *) fail "POST $1 with $2: HTTP $api_status $api_body" ;; esac
}

wait_for_task() {
  local task_id=$1 response state waited=0
  [ -n "$task_id" ] && [ "$task_id" != null ] || fail "no task to wait for: $api_body"
  while :; do
    faynosync_api GET "tuf/v1/task?task_id=$task_id"
    response=$api_body
    state=$(jq -r '.data.state' <<<"$response")
    case $state in
      SUCCESS) break ;;
      FAILURE | ERRORED | REVOKED) fail "task $task_id: $response" ;;
    esac
    [ "$waited" -lt 120 ] || fail "task $task_id still $state after 120s"
    sleep 1
    waited=$((waited + 1))
  done
  [ "$(jq -r '.data.result.status' <<<"$response")" = true ] || fail "task $task_id failed: $response"
  task_result=$(jq -c '.data.result' <<<"$response")
}

# The files the last rotation told the operator to paste, in the order it gave.
printed_paths() {
  printf '%s\n' "$rotation_output" | sed -n "s/.*$1 -> paste //p"
}

# faynoSync's dashboard wraps what is pasted; the API takes the wrapped form.
# The task the root starts stays pending until the last signature lands.
submit_root_update() {
  local signature task_id last_message=""
  jq '{metadata: {root: .}}' "$kms_dir/out/root-metadata.json" >"$work_dir/request.json"
  faynosync_post_json "tuf/v1/metadata?appName=$app_name" "$work_dir/request.json"
  task_id=$(jq -r '.data.task_id' <<<"$api_body")

  for signature in $(printed_paths "Submit signature"); do
    jq '{role: "root", signature: .}' "$signature" >"$work_dir/request.json"
    faynosync_api POST "tuf/v1/metadata/sign?appName=$app_name" -H 'Content-Type: application/json' -d @"$work_dir/request.json"
    # every signature but the last is answered with the progress so far
    case "$api_status $api_body" in
      2??" "*) last_message=$(jq -r '.message' <<<"$api_body") ;;
      *Progress:*) last_message=progress ;;
      *) fail "signature $signature: HTTP $api_status $api_body" ;;
    esac
  done
  assert_equal "$last_message" "Metadata update finished" "the last signature completed the root update"
  wait_for_task "$task_id"
}

# The step tuf-kms marks REQUIRED after an online role rotation: re-sign the
# role with its new key, or clients reject what the server keeps serving.
update_online_role() {
  jq -n --arg role "$1" '{roles: [$role]}' >"$work_dir/request.json"
  faynosync_post_json "tuf/v1/metadata/online?appName=$app_name" "$work_dir/request.json"
  wait_for_task "$(jq -r '.data.task_id' <<<"$api_body")"
}

submit_delegated_rotation() {
  local signature task_id
  faynosync_post_json "tuf/v1/metadata/delegated/rotate?appName=$app_name" "$kms_dir/out/delegated-rotation-request.json"
  task_id=$(jq -r '.data.task_id' <<<"$api_body")
  for signature in $(printed_paths "Submit sign payload"); do
    faynosync_post_json "tuf/v1/metadata/sign?appName=$app_name" "$signature"
    log_info "signed: $(jq -r '.message' <<<"$api_body")"
  done
  wait_for_task "$task_id"
}

# Uploads one artifact and has faynoSync sign it; target_path is its TUF path.
upload_and_publish() {
  local version=$1 size=$2 file=$work_dir/upload/$app_name-$1.bin
  random_file "$file" "$size"
  faynosync_api POST upload -F "file=@$file" \
    -F "data={\"app_name\":\"$app_name\",\"version\":\"$version\",\"channel\":\"stable\",\"publish\":true,\"platform\":\"linux\",\"arch\":\"amd64\"}"
  [ "$api_status" = 200 ] || fail "upload $version: HTTP $api_status $api_body"

  jq -n --arg app_id "$app_id" --arg version "$version" '{app_id: $app_id, version: $version}' >"$work_dir/request.json"
  faynosync_post_json tuf/v1/artifacts/publish "$work_dir/request.json"
  target_path=$(jq -r '.data.artifacts[0]' <<<"$api_body")
  wait_for_task "$(jq -r '.data.task_id' <<<"$api_body")"
  assert_contains "$task_result" "$target_path" "faynoSync signed $target_path"
}

assert_role_signed_by_active_key() {
  local role=$1 keystore_role=${2:-$1}
  assert_equal "$(signer_of "$role")" "$(keystore_ids "$keystore_role" active)" "$role is signed by its active key"
}

trap cleanup EXIT

log_step "Prepare: build tuf-kms, install the go-tuf client, start faynoSync"
rm -rf "$kms_dir" "$work_dir/upload" "$work_dir"/*client*
mkdir -p "$kms_dir/keys/online"
build_tuf_kms
install_tuf_client
compose down -v >/dev/null 2>&1 || true
# latest moves with every release; never test against a stale local copy.
# FAYNOSYNC_PULL=0 keeps a locally built image.
[ "${FAYNOSYNC_PULL:-1}" = 0 ] || compose pull --quiet backend
compose up -d --quiet-pull db cache s3 s3-web
prepare_garage
compose up -d backend
wait_until 120 "faynoSync API" curl -sf "$api_url/health"
log_info "server image: $(docker image inspect "${FAYNOSYNC_IMAGE:-ku9nov/faynosync:latest}" --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}} (local build){{end}}')"

log_step "Admin account and the application"
jq -n --arg password "$admin_password" '{username: "admin", password: $password, api_key: "e2e-only-api-key"}' >"$work_dir/request.json"
faynosync_post_json signup "$work_dir/request.json"
jq -n --arg password "$admin_password" '{username: "admin", password: $password}' >"$work_dir/request.json"
faynosync_post_json login "$work_dir/request.json"
jwt_token=$(jq -r '.token' <<<"$api_body")
faynosync_api POST app/create -F "data={\"app\":\"$app_name\"}"
[ "$api_status" = 200 ] || fail "create app: $api_body"
app_id=$(jq -r '.[]' <<<"$api_body")
for kind in channel:stable platform:linux arch:amd64; do
  jq -n --arg key "${kind%%:*}" --arg value "${kind#*:}" '{($key): $value}' >"$work_dir/request.json"
  faynosync_post_json "${kind%%:*}/create" "$work_dir/request.json"
done
log_info "app $app_name: $app_id"

log_step "Bootstrap: separate keys for every online role and the delegation"
tuf_kms init --app "$app_name" --admin "$admin_name" --metadata-url "$public_url/tuf_metadata"
tuf_kms bootstrap generate
tuf_kms verify
cp "$kms_dir/trust/root.json" "$pinned_root"
faynosync_post_json tuf/v1/bootstrap "$kms_dir/out/bootstrap-payload.json"
wait_for_task "$(jq -r '.data.task_id' <<<"$api_body")"
tuf_kms fetch
assert_contains "$command_output" "Keystore matches the repository" "keystore matches faynoSync"
for role in timestamp snapshot targets; do
  assert_role_signed_by_active_key "$role"
done
assert_file_missing "$kms_dir/out/online-keys" "fetch cleared out/ after the bootstrap"

log_step "Clients: publish an artifact and download it"
upload_and_publish 1.0.0 100000
first_artifact=$target_path
download_as_fresh_client "$first_artifact"
download_as_existing_client "$first_artifact"

for role in timestamp snapshot targets; do
  log_step "Rotate the $role key"
  old_key=$(keystore_ids "$role" active)
  tuf_kms rotate role "$role" --yes
  rotation_output=$command_output
  tuf_kms verify
  submit_root_update
  update_online_role "$role"
  tuf_kms fetch
  assert_equal "$(keystore_ids "$role" retired)" "$old_key" "old $role key is retired"
  assert_role_signed_by_active_key "$role"
  download_as_fresh_client "$first_artifact"
  download_as_existing_client "$first_artifact"
done

log_step "Snapshot with two keys and threshold two"
tuf_kms rotate role snapshot --keys 2 --threshold 2 --yes
rotation_output=$command_output
submit_root_update
update_online_role snapshot
tuf_kms fetch
assert_equal "$(jq -r '[.signatures[].keyid] | sort | join(",")' "$kms_dir/trust/snapshot.json")" \
  "$(keystore_ids snapshot active)" "snapshot is signed by both active keys"
download_as_fresh_client "$first_artifact"
download_as_existing_client "$first_artifact"

log_step "Back to one snapshot key: lowering a threshold has to be confirmed"
expect_failure "lowering the threshold without --yes" "$work_dir/bin/tuf-kms" --dir "$kms_dir" rotate role snapshot --keys 1 --threshold 1
assert_equal "$(keystore_ids snapshot pending)" "" "the refused run generated no key"
tuf_kms rotate role snapshot --keys 1 --threshold 1 --yes
rotation_output=$command_output
submit_root_update
update_online_role snapshot
tuf_kms fetch
assert_role_signed_by_active_key snapshot
download_as_existing_client "$first_artifact"

log_step "Rotate the delegated role's key"
old_key=$(keystore_ids delegated active)
tuf_kms rotate delegated default --yes
rotation_output=$command_output
submit_delegated_rotation
tuf_kms fetch
assert_equal "$(keystore_ids delegated retired)" "$old_key" "old delegated key is retired"
assert_role_signed_by_active_key default delegated
upload_and_publish 1.0.1 50000
download_as_existing_client "$target_path"
download_as_fresh_client "$first_artifact"

log_step "Rotate root: signed by the old and the new root keys"
old_root_keys=$(keystore_ids root active)
root_expiry_before=$(root_expires)
tuf_kms rotate root --yes
rotation_output=$command_output
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_equal "$(keystore_ids root retired)" "$old_root_keys" "old root keys are retired"
assert_equal "$(root_expires)" "$root_expiry_before" "root expiry kept to the second"
download_as_fresh_client "$first_artifact"
download_as_existing_client "$first_artifact"

log_step "Renew root: new version and expiry, same keys"
version_before=$(root_version)
tuf_kms renew root --expires 300 --yes
rotation_output=$command_output
tuf_kms verify
submit_root_update
tuf_kms fetch
assert_equal "$(root_version)" "$((version_before + 1))" "root version went up by one"
assert_file_missing "$kms_dir/out/root-metadata.json" "fetch cleared out/ after the renewal"
download_as_existing_client "$first_artifact"

log_step "Prune: private keys of retired keys go, the record stays"
tuf_kms keys prune --yes
assert_equal "$(ls "$kms_dir/keys/online" | wc -l | tr -d ' ')" 4 "one key file per online role and the delegation"
assert_equal "$(ls "$kms_dir/keys/root" | sort | paste -sd, -)" "$(keystore_ids root active)" "only the active root key files are left"

log_step "Commands of the other server are refused"
expect_failure "rotate online is RSTUF's" "$work_dir/bin/tuf-kms" --dir "$kms_dir" rotate online
expect_failure "hash bins are RSTUF's" "$work_dir/bin/tuf-kms" --dir "$kms_dir" bootstrap generate --force --bins 8
expect_failure "a keystore cannot move to RSTUF" \
  "$work_dir/bin/tuf-kms" --dir "$kms_dir" init --force --server rstuf --api-url http://localhost

printf '\nPASS: tuf-kms on faynoSync, %d steps\n' "$step_number"
