# Shared helpers for the end-to-end scripts. Sourced, never run directly.
# Written for bash 3.2 (macOS) as well as CI: no associative arrays, no mapfile.

set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tuf_client_version=v2.4.1
step_number=0

export TUF_KMS_PASSPHRASE=e2e-only-passphrase

log_step() {
  step_number=$((step_number + 1))
  printf '\n=== %02d. %s\n' "$step_number" "$*"
}

log_info() {
  printf '    %s\n' "$*"
}

fail() {
  printf '\nFAIL: %s\n' "$*" >&2
  exit 1
}

assert_equal() {
  local actual=$1 expected=$2 what=$3
  [ "$actual" = "$expected" ] || fail "$what: got '$actual', want '$expected'"
  log_info "ok: $what"
}

assert_not_equal() {
  local actual=$1 unexpected=$2 what=$3
  [ "$actual" != "$unexpected" ] || fail "$what: still '$actual'"
  log_info "ok: $what"
}

assert_contains() {
  local haystack=$1 needle=$2 what=$3
  case "$haystack" in
    *"$needle"*) log_info "ok: $what" ;;
    *) fail "$what: output does not contain '$needle':
$haystack" ;;
  esac
}

assert_file_missing() {
  local path=$1 what=$2
  [ ! -e "$path" ] || fail "$what: $path still exists"
  log_info "ok: $what"
}

# Runs a command that must fail; its output is kept in command_output. No stdin,
# so a confirmation prompt fails instead of waiting.
expect_failure() {
  local what=$1
  shift
  if command_output=$("$@" 2>&1 </dev/null); then
    fail "$what: the command succeeded:
$command_output"
  fi
  log_info "ok: $what"
}

# Polls a command until it succeeds or the timeout (seconds) runs out.
wait_until() {
  local timeout=$1 what=$2
  shift 2
  local waited=0
  until "$@" >/dev/null 2>&1; do
    [ "$waited" -lt "$timeout" ] || fail "timed out after ${timeout}s waiting for $what"
    sleep 1
    waited=$((waited + 1))
  done
}

build_tuf_kms() {
  mkdir -p "$work_dir/bin"
  (cd "$repo_root" && go build -o "$work_dir/bin/tuf-kms" .)
}

install_tuf_client() {
  [ -x "$work_dir/bin/tuf-client" ] && return
  GOBIN="$work_dir/bin" go install "github.com/theupdateframework/go-tuf/v2/examples/cli/tuf-client@$tuf_client_version"
}

# Every tuf-kms call runs against the scenario's own keystore; the output stays
# in command_output for the assertions and is echoed for the log.
tuf_kms() {
  if ! command_output=$("$work_dir/bin/tuf-kms" --dir "$kms_dir" "$@" 2>&1 </dev/null); then
    printf '%s\n' "$command_output" >&2
    fail "tuf-kms $*"
  fi
  printf '%s\n' "$command_output" | sed 's/^/    | /'
}

# Key ID the trusted copy of a role is signed with.
signer_of() {
  jq -r '.signatures[0].keyid' "$kms_dir/trust/$1.json"
}

keystore_ids() {
  local role=$1 status=$2
  jq -r --arg role "$role" --arg status "$status" \
    '[.keys[] | select(.role == $role and .status == $status) | .key_id] | sort | join(",")' \
    "$kms_dir/keystore.json"
}

root_expires() {
  jq -r '.signed.expires' "$kms_dir/trust/root.json"
}

root_version() {
  jq -r '.signed.version' "$kms_dir/trust/root.json"
}

# The go-tuf example client stores the root under the exact name given to -f,
# relative to its metadata dir, so it has to be a bare file name.
run_tuf_client() {
  local client_dir=$1 target=$2
  if [ ! -d "$client_dir/tuf_metadata" ]; then
    mkdir -p "$client_dir"
    cp "$pinned_root" "$client_dir/root.json"
    (cd "$client_dir" && "$work_dir/bin/tuf-client" init -u "$client_metadata_url" -f root.json >/dev/null)
  fi
  (cd "$client_dir" && "$work_dir/bin/tuf-client" get -u "$client_metadata_url" -t "$client_targets_url" --nonprefixed "$target" 2>&1)
}

# A client that has never seen the repository: starts from the pinned root
# every time and walks the whole root chain.
download_as_fresh_client() {
  local target=$1 client_dir
  client_dir=$(mktemp -d "$work_dir/fresh-client.XXXXXX")
  if ! command_output=$(run_tuf_client "$client_dir" "$target"); then
    rm -rf "$client_dir"
    fail "fresh client could not download $target:
$command_output"
  fi
  rm -rf "$client_dir"
  log_info "ok: fresh client downloaded and verified $target"
}

# An installed application: keeps its metadata between runs and has to follow
# every rotation from what it trusted last time.
download_as_existing_client() {
  local target=$1
  if ! command_output=$(run_tuf_client "$work_dir/existing-client" "$target"); then
    fail "existing client could not download $target:
$command_output"
  fi
  log_info "ok: existing client verified $target"
}

download_must_be_rejected() {
  local target=$1 reason=$2 client_dir
  client_dir=$(mktemp -d "$work_dir/fresh-client.XXXXXX")
  if command_output=$(run_tuf_client "$client_dir" "$target"); then
    rm -rf "$client_dir"
    fail "client accepted tampered $target"
  fi
  rm -rf "$client_dir"
  assert_contains "$command_output" "$reason" "client rejected tampered $target"
}

random_file() {
  local path=$1 size=$2
  mkdir -p "$(dirname "$path")"
  head -c "$size" /dev/urandom >"$path"
}

file_sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

file_size() {
  wc -c <"$1" | tr -d ' '
}
