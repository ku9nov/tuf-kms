package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
)

func rootKeysOnDisk(t *testing.T, pass []byte, n int) (*keystore.Store, []keystore.Entry) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "keys", "root"), 0o700); err != nil {
		t.Fatal(err)
	}
	store := keystore.New(dir)
	for i := 0; i < n; i++ {
		k, err := keys.Generate("ed25519")
		if err != nil {
			t.Fatal(err)
		}
		rel := filepath.Join("keys", "root", k.ID)
		if err := k.Save(filepath.Join(dir, rel), pass); err != nil {
			t.Fatal(err)
		}
		store.Add(keystore.Entry{KeyID: k.ID, Role: keystore.RoleRoot, File: rel, Status: keystore.StatusActive})
	}
	return store, store.Active(keystore.RoleRoot)
}

// Rotating root is how a lost key is replaced, so its missing file must not
// stop a rotation the remaining keys can sign.
func TestRootSignersSkipALostKeyFile(t *testing.T) {
	pass := []byte("test-only")
	store, entries := rootKeysOnDisk(t, pass, 3)
	if err := os.Remove(store.KeyPath(entries[0])); err != nil {
		t.Fatal(err)
	}

	signers, err := loadRootSigners(store, entries, pass, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(signers) != 2 || signers[0].ID != entries[1].KeyID || signers[1].ID != entries[2].KeyID {
		t.Fatalf("got %d signers, want the two keys still on disk", len(signers))
	}

	if err := os.Remove(store.KeyPath(entries[1])); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRootSigners(store, entries, pass, 2); err == nil {
		t.Fatal("one key on disk was accepted for threshold two")
	}
}

// A typo in the passphrase must not read as a missing key and quietly fall
// through to the next one.
func TestRootSignersStopOnAWrongPassphrase(t *testing.T) {
	store, entries := rootKeysOnDisk(t, []byte("test-only"), 3)

	if _, err := loadRootSigners(store, entries, []byte("wrong"), 2); err == nil {
		t.Fatal("a wrong passphrase was accepted")
	}
}
