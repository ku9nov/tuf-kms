package keystore

import (
	"path/filepath"
	"testing"
	"time"
)

func entry(id, role, delegated, status string) Entry {
	return Entry{
		KeyID:         id,
		Role:          role,
		DelegatedRole: delegated,
		KeyType:       "ed25519",
		Scheme:        "ed25519",
		File:          "keys/online/" + id,
		Status:        status,
		CreatedAt:     time.Now().UTC(),
	}
}

func statusOf(t *testing.T, s *Store, id string) string {
	t.Helper()
	e, ok := s.ByID(id)
	if !ok {
		t.Fatalf("key %s not found", id)
	}
	return e.Status
}

func TestPromoteRetiresReplacedKeys(t *testing.T) {
	s := New(t.TempDir())
	s.Add(entry("old1", RoleTargets, "", StatusActive))
	s.Add(entry("new1", RoleTargets, "", StatusPending))
	s.Add(entry("ts1", RoleTimestamp, "", StatusActive))

	s.Promote([]string{"new1"})

	if got := statusOf(t, s, "new1"); got != StatusActive {
		t.Fatalf("new1 is %s, want active", got)
	}
	if got := statusOf(t, s, "old1"); got != StatusRetired {
		t.Fatalf("old1 is %s, want retired", got)
	}
	if got := statusOf(t, s, "ts1"); got != StatusActive {
		t.Fatalf("ts1 is %s, want active: an unrelated role must not be touched", got)
	}
}

// Delegated roles are separate groups: rotating one must not retire another.
func TestPromoteKeepsOtherDelegatedRoles(t *testing.T) {
	s := New(t.TempDir())
	s.Add(entry("a-old", RoleDelegated, "alpha", StatusActive))
	s.Add(entry("a-new", RoleDelegated, "alpha", StatusPending))
	s.Add(entry("b-old", RoleDelegated, "beta", StatusActive))

	s.Promote([]string{"a-new"})

	if got := statusOf(t, s, "a-old"); got != StatusRetired {
		t.Fatalf("a-old is %s, want retired", got)
	}
	if got := statusOf(t, s, "b-old"); got != StatusActive {
		t.Fatalf("b-old is %s, want active", got)
	}
}

func TestPromoteIsIdempotent(t *testing.T) {
	s := New(t.TempDir())
	s.Add(entry("old1", RoleRoot, "", StatusActive))
	s.Add(entry("new1", RoleRoot, "", StatusPending))

	s.Promote([]string{"new1"})
	s.Promote([]string{"new1"})

	if got := statusOf(t, s, "new1"); got != StatusActive {
		t.Fatalf("new1 is %s, want active", got)
	}
	if got := statusOf(t, s, "old1"); got != StatusRetired {
		t.Fatalf("old1 is %s, want retired", got)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := New(dir)
	s.Thresholds[RoleRoot] = 2
	s.Add(entry("k1", RoleRoot, "", StatusActive))
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Thresholds[RoleRoot] != 2 {
		t.Fatal("thresholds lost on round trip")
	}
	if len(loaded.Keys) != 1 || loaded.Keys[0].KeyID != "k1" {
		t.Fatal("keys lost on round trip")
	}
	if loaded.KeyPath(loaded.Keys[0]) != dir+"/keys/online/k1" {
		t.Fatalf("unexpected key path %s", loaded.KeyPath(loaded.Keys[0]))
	}
}

func TestLoadMissingIsAnError(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("expected an error for a missing keystore")
	}
}

func TestActiveFiltersByRoleAndStatus(t *testing.T) {
	s := New(t.TempDir())
	s.Add(entry("r1", RoleRoot, "", StatusActive))
	s.Add(entry("r2", RoleRoot, "", StatusRetired))
	s.Add(entry("r3", RoleRoot, "", StatusPending))

	if got := len(s.Active(RoleRoot)); got != 1 {
		t.Fatalf("active root keys: %d, want 1", got)
	}
	if got := len(s.Pending(RoleRoot)); got != 1 {
		t.Fatalf("pending root keys: %d, want 1", got)
	}
}

func TestSyncThresholdsReplacesTheWholeMap(t *testing.T) {
	s := New(t.TempDir())
	s.Thresholds = map[string]int{"root": 4, "timestamp": 2, "superRole": 2}

	changed := s.SyncThresholds(map[string]int{"root": 4, "timestamp": 1, "delegated:superRole": 2})

	if got, want := s.Thresholds["timestamp"], 1; got != want {
		t.Fatalf("timestamp threshold is %d, want the live %d", got, want)
	}
	if _, ok := s.Thresholds["superRole"]; ok {
		t.Fatal("a delegated role recorded under its bare name must not survive")
	}
	if got := s.Thresholds["delegated:superRole"]; got != 2 {
		t.Fatalf("delegated threshold is %d, want 2", got)
	}

	if _, ok := changed["root"]; ok {
		t.Fatal("an unchanged threshold was reported as drift")
	}
	if got := changed["timestamp"]; got != [2]int{2, 1} {
		t.Fatalf("drift for timestamp is %v, want [2 1]", got)
	}
}

func TestForgetKeepsTheEntry(t *testing.T) {
	s := New("/store")
	s.Add(Entry{KeyID: "k1", Role: RoleTimestamp, File: "keys/online/k1", Status: StatusRetired})

	path, ok := s.Forget("k1")
	if !ok {
		t.Fatal("Forget reported nothing to do")
	}
	if path != filepath.Join("/store", "keys", "online", "k1") {
		t.Fatalf("path %q", path)
	}

	e, ok := s.ByID("k1")
	if !ok {
		t.Fatal("the entry was removed instead of keeping the audit trail")
	}
	if e.File != "" {
		t.Fatalf("file reference %q still recorded", e.File)
	}
	if _, ok := s.Forget("k1"); ok {
		t.Fatal("Forget is not idempotent")
	}
}
