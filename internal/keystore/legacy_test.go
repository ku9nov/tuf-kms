package keystore

import (
	"os"
	"path/filepath"
	"testing"
)

func writeLegacy(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const fullKeyInfo = `{
  "algorithm": "ed25519",
  "root_keys": [
    {"key_id": "r1", "public_hex": "aa", "file": "root_keys_myapp_admin/r1", "role": "root"},
    {"key_id": "r2", "public_hex": "bb", "file": "root_keys_myapp_admin/r2", "role": "root"}
  ],
  "root_threshold": 2,
  "timestamp_keys": [{"key_id": "t1", "public_hex": "cc", "file": "private_keys/t1", "role": "timestamp"}],
  "timestamp_threshold": 1,
  "snapshot_keys": [{"key_id": "s1", "public_hex": "dd", "file": "private_keys/s1", "role": "snapshot"}],
  "snapshot_threshold": 1,
  "targets_keys": [{"key_id": "g1", "public_hex": "ee", "file": "private_keys/g1", "role": "targets"}],
  "targets_threshold": 1,
  "delegation_keys": [
    {"key_id": "d1", "public_hex": "ff", "file": "private_keys/d1", "role": "delegation", "delegation_role_name": "default"}
  ],
  "delegation_role": {"name": "default", "paths": ["admin/myapp/*"], "threshold": 1, "terminating": false}
}`

func TestParseLegacyReadsEveryRole(t *testing.T) {
	dir := t.TempDir()
	got, err := ParseLegacy(writeLegacy(t, dir, "key_info.json", fullKeyInfo))
	if err != nil {
		t.Fatal(err)
	}

	if len(got.Keys) != 6 {
		t.Fatalf("got %d keys, want 6", len(got.Keys))
	}
	if got.Algorithm != "ed25519" {
		t.Fatalf("algorithm %q", got.Algorithm)
	}

	want := map[string]int{RoleRoot: 2, RoleTimestamp: 1, RoleSnapshot: 1, RoleTargets: 1, RoleDelegated + ":default": 1}
	for role, n := range want {
		if got.Thresholds[role] != n {
			t.Fatalf("threshold for %s is %d, want %d", role, got.Thresholds[role], n)
		}
	}

	var delegated *LegacyKey
	for i := range got.Keys {
		if got.Keys[i].Role == RoleDelegated {
			delegated = &got.Keys[i]
		}
	}
	if delegated == nil || delegated.DelegatedRole != "default" {
		t.Fatal("delegated role name not carried over")
	}
}

// The scripts run one directory above the key folders, so "file" is relative to
// the key_info file itself.
func TestParseLegacyResolvesPathsAgainstTheFile(t *testing.T) {
	dir := t.TempDir()
	path := writeLegacy(t, dir, "key_info.json", fullKeyInfo)

	got, err := ParseLegacy(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range got.Keys {
		if !filepath.IsAbs(k.Path) {
			t.Fatalf("path %q is not absolute", k.Path)
		}
	}
	if got.Keys[0].Path != filepath.Join(dir, "root_keys_myapp_admin", "r1") {
		t.Fatalf("unexpected path %s", got.Keys[0].Path)
	}
}

// new_<role>_keys_info_*.json files carry a single section.
func TestParseLegacyAcceptsPartialFiles(t *testing.T) {
	dir := t.TempDir()
	body := `{"root_keys": [{"key_id": "r1", "public_hex": "aa", "file": "root_keys/r1", "role": "root"}]}`

	got, err := ParseLegacy(writeLegacy(t, dir, "new_root_keys_info.json", body))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Keys) != 1 || got.Keys[0].Role != RoleRoot {
		t.Fatalf("got %+v", got.Keys)
	}
	if len(got.Thresholds) != 0 {
		t.Fatalf("partial file should not invent thresholds, got %v", got.Thresholds)
	}
}

// The delegated rotation script records keytype and scheme explicitly.
func TestParseLegacyKeepsExplicitKeyType(t *testing.T) {
	dir := t.TempDir()
	body := `{"delegation_keys": [{"key_id": "d1", "public_hex": "-----BEGIN PUBLIC KEY-----\n",
	  "file": "private_keys/d1", "role": "delegation", "delegation_role_name": "default",
	  "keytype": "ecdsa", "scheme": "ecdsa-sha2-nistp256"}]}`

	got, err := ParseLegacy(writeLegacy(t, dir, "new_default_keys_info.json", body))
	if err != nil {
		t.Fatal(err)
	}
	if got.Keys[0].KeyType != "ecdsa" || got.Keys[0].Scheme != "ecdsa-sha2-nistp256" {
		t.Fatalf("got %+v", got.Keys[0])
	}
}

func TestParseLegacyRejectsEmptyAndBroken(t *testing.T) {
	dir := t.TempDir()

	if _, err := ParseLegacy(writeLegacy(t, dir, "empty.json", `{"algorithm":"ed25519"}`)); err == nil {
		t.Fatal("expected an error for a file with no keys")
	}
	if _, err := ParseLegacy(writeLegacy(t, dir, "noid.json", `{"root_keys":[{"file":"x"}]}`)); err == nil {
		t.Fatal("expected an error for an entry without key_id")
	}
	if _, err := ParseLegacy(filepath.Join(dir, "nope.json")); err == nil {
		t.Fatal("expected an error for a missing file")
	}
}
