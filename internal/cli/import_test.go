package cli

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
)

// Builds a directory shaped like a working installation of the Python scripts.
func legacyInstall(t *testing.T) (dir string, rootID string, onlineID string) {
	t.Helper()
	dir = t.TempDir()

	for _, sub := range []string{"root_keys_myapp_admin", "private_keys"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	rootKey, err := keys.Generate("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if err := rootKey.Save(filepath.Join(dir, "root_keys_myapp_admin", rootKey.ID), nil); err != nil {
		t.Fatal(err)
	}

	targetsKey, err := keys.Generate("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if err := targetsKey.Save(filepath.Join(dir, "private_keys", targetsKey.ID), nil); err != nil {
		t.Fatal(err)
	}

	body := `{
	  "algorithm": "ed25519",
	  "root_keys": [{"key_id": "` + rootKey.ID + `", "public_hex": "` + rootKey.Public + `",
	                 "file": "root_keys_myapp_admin/` + rootKey.ID + `", "role": "root"}],
	  "root_threshold": 1,
	  "targets_keys": [{"key_id": "` + targetsKey.ID + `", "public_hex": "` + targetsKey.Public + `",
	                    "file": "private_keys/` + targetsKey.ID + `", "role": "targets"}],
	  "targets_threshold": 1
	}`
	if err := os.WriteFile(filepath.Join(dir, "key_info_myapp_admin.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, rootKey.ID, targetsKey.ID
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := &config.Config{App: "myapp", Admin: "admin", KeyType: "ed25519", Dir: t.TempDir()}
	if err := cfg.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestImportCopiesKeysAndEncryptsRoot(t *testing.T) {
	src, rootID, onlineID := legacyInstall(t)
	cfg := testConfig(t)

	legacy, err := keystore.ParseLegacy(filepath.Join(src, "key_info_myapp_admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := importKeys(cfg, legacy, []byte("pass"), io.Discard); err != nil {
		t.Fatal(err)
	}

	store, err := keystore.Load(cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Keys) != 2 {
		t.Fatalf("imported %d keys, want 2", len(store.Keys))
	}
	if store.Thresholds[keystore.RoleRoot] != 1 {
		t.Fatal("thresholds not carried over")
	}

	rootPEM, err := os.ReadFile(filepath.Join(cfg.RootKeysDir(), rootID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rootPEM), "ENCRYPTED PRIVATE KEY") {
		t.Fatal("root key was not encrypted on import")
	}

	onlinePEM, err := os.ReadFile(filepath.Join(cfg.OnlineKeysDir(), onlineID))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(onlinePEM), "ENCRYPTED") {
		t.Fatal("online key must stay plain, the server reads it directly")
	}

	// The encrypted copy must still load back to the same key.
	reloaded, err := keys.Load(filepath.Join(cfg.RootKeysDir(), rootID), []byte("pass"))
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.ID != rootID {
		t.Fatalf("key id changed on import: %s -> %s", rootID, reloaded.ID)
	}
}

// The private key is the authority; a key_info claiming a different ID is a
// corrupted or mismatched install and must not be imported silently.
func TestImportRejectsKeyIDMismatch(t *testing.T) {
	src, _, _ := legacyInstall(t)
	cfg := testConfig(t)

	legacy, err := keystore.ParseLegacy(filepath.Join(src, "key_info_myapp_admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	legacy.Keys[0].KeyID = strings.Repeat("0", 64)

	err = importKeys(cfg, legacy, []byte("pass"), io.Discard)
	if err == nil {
		t.Fatal("expected an error on key ID mismatch")
	}
	if !strings.Contains(err.Error(), "key ID") {
		t.Fatalf("unhelpful error: %v", err)
	}
}

func TestImportKeepsPublicOnlyEntryWhenKeyFileIsMissing(t *testing.T) {
	src, _, _ := legacyInstall(t)
	cfg := testConfig(t)

	legacy, err := keystore.ParseLegacy(filepath.Join(src, "key_info_myapp_admin.json"))
	if err != nil {
		t.Fatal(err)
	}
	legacy.Keys[0].Path = filepath.Join(src, "gone")

	var out strings.Builder
	if err := importKeys(cfg, legacy, nil, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "not found") {
		t.Fatalf("missing key should be reported, got:\n%s", out.String())
	}

	store, err := keystore.Load(cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := store.ByID(legacy.Keys[0].KeyID)
	if !ok {
		t.Fatal("public-only entry was dropped")
	}
	if entry.File != "" {
		t.Fatalf("entry should have no file, got %q", entry.File)
	}
}
