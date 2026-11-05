package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/trust"
)

func liveSnapshot(timestampKeyIDs []string, timestampThreshold int, delegatedKeyIDs []string) *trust.Snapshot {
	ids := make([]any, 0, len(timestampKeyIDs))
	for _, id := range timestampKeyIDs {
		ids = append(ids, id)
	}
	delegKeys := canonical.Doc{}
	delegIDs := make([]any, 0, len(delegatedKeyIDs))
	for _, id := range delegatedKeyIDs {
		delegKeys[id] = canonical.Doc{"keytype": "ed25519", "scheme": "ed25519", "keyval": canonical.Doc{"public": "x"}}
		delegIDs = append(delegIDs, id)
	}

	return &trust.Snapshot{
		Root: canonical.Doc{"signed": canonical.Doc{
			"_type":   "root",
			"version": 4,
			"expires": "2027-09-10T09:55:23Z",
			"roles": canonical.Doc{
				"root":      canonical.Doc{"keyids": []any{"r1"}, "threshold": 1},
				"timestamp": canonical.Doc{"keyids": ids, "threshold": timestampThreshold},
			},
		}},
		Targets: canonical.Doc{"signed": canonical.Doc{
			"_type": "targets",
			"delegations": canonical.Doc{
				"keys":  delegKeys,
				"roles": []any{canonical.Doc{"name": "superRole", "keyids": delegIDs, "threshold": 2}},
			},
		}},
	}
}

func storeOnDisk(t *testing.T, dir string, thresholds map[string]int, entries ...keystore.Entry) {
	t.Helper()
	s := keystore.New(dir)
	s.Thresholds = thresholds
	for _, e := range entries {
		s.Add(e)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
}

func reconcileOutput(t *testing.T, dir string, snap *trust.Snapshot) string {
	t.Helper()
	var out bytes.Buffer
	if err := reconcile(&config.Config{Dir: dir}, snap, &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The retired list used to be every key ever retired, printed under a heading
// that said they had just been promoted.
func TestFetchReportsOnlyWhatChangedNow(t *testing.T) {
	dir := t.TempDir()
	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 2, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "old-history", Role: keystore.RoleSnapshot, Status: keystore.StatusRetired},
		keystore.Entry{KeyID: "ts-old", Role: keystore.RoleTimestamp, File: "keys/online/ts-old", Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts-new", Role: keystore.RoleTimestamp, File: "keys/online/ts-new", Status: keystore.StatusPending},
		keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
	)

	got := reconcileOutput(t, dir, liveSnapshot([]string{"ts-new"}, 2, []string{"d1"}))

	if !strings.Contains(got, "ts-new -> active") {
		t.Fatalf("promotion not reported:\n%s", got)
	}
	if !strings.Contains(got, "ts-old -> retired") {
		t.Fatalf("the key that was just replaced was not reported:\n%s", got)
	}
	if strings.Contains(got, "old-history") {
		t.Fatalf("a key retired long ago was reported as if it just happened:\n%s", got)
	}
}

// Nothing ever told the operator that the replaced online key is still sitting
// in ONLINE_KEY_DIR on the server.
func TestFetchNamesOnlineKeysToDeleteFromTheServer(t *testing.T) {
	dir := t.TempDir()
	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 2, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts-old", Role: keystore.RoleTimestamp, File: "keys/online/ts-old", Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts-new", Role: keystore.RoleTimestamp, File: "keys/online/ts-new", Status: keystore.StatusPending},
		keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
	)

	got := reconcileOutput(t, dir, liveSnapshot([]string{"ts-new"}, 2, []string{"d1"}))

	if !strings.Contains(got, "ONLINE_KEY_DIR") || !strings.Contains(got, "ts-old") {
		t.Fatalf("no cleanup instruction for the server:\n%s", got)
	}
}

// 'Keystore already matches the repository' was printed while the recorded
// timestamp threshold was 2 and the repository enforced 1.
func TestFetchTakesThresholdsFromTheRepository(t *testing.T) {
	dir := t.TempDir()
	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 2, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts1", Role: keystore.RoleTimestamp, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts2", Role: keystore.RoleTimestamp, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
	)

	got := reconcileOutput(t, dir, liveSnapshot([]string{"ts1", "ts2"}, 1, []string{"d1"}))

	if !strings.Contains(got, "timestamp") || !strings.Contains(got, "2 -> 1") {
		t.Fatalf("threshold drift not reported:\n%s", got)
	}
	if strings.Contains(got, "matches the repository") {
		t.Fatalf("drift was reported as a match:\n%s", got)
	}

	reloaded, err := keystore.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Thresholds["timestamp"] != 1 {
		t.Fatalf("recorded threshold is %d, want the live 1", reloaded.Thresholds["timestamp"])
	}
}

func TestFetchReportsKeysItHasNeverSeen(t *testing.T) {
	dir := t.TempDir()
	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 1, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts1", Role: keystore.RoleTimestamp, Status: keystore.StatusActive},
	)

	got := reconcileOutput(t, dir, liveSnapshot([]string{"rotated-else"}, 1, []string{"d1"}))

	for _, want := range []string{"rotated-else", "another machine", "not trusted by the repository", "ts1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("drift report is missing %q:\n%s", want, got)
		}
	}
}

// Once the repository serves the new keys, what is left in out/ is a spent
// submission: stale metadata and private online keys with no reason to stay.
func TestFetchClearsSpentOutputs(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "out")
	if err := os.MkdirAll(filepath.Join(outDir, "online-keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"root-metadata.json", filepath.Join("online-keys", "ts-new")} {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 1, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts-new", Role: keystore.RoleTimestamp, Status: keystore.StatusPending},
		keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
	)

	reconcileOutput(t, dir, liveSnapshot([]string{"ts-new"}, 1, []string{"d1"}))

	if _, err := os.Stat(filepath.Join(outDir, "root-metadata.json")); !os.IsNotExist(err) {
		t.Fatal("the applied metadata is still in out/")
	}
	if _, err := os.Stat(filepath.Join(outDir, "online-keys")); !os.IsNotExist(err) {
		t.Fatal("private online keys are still in out/")
	}
}

// Any error other than "no keystore" used to read as "no keystore", so a broken
// file silently skipped the promotion.
func TestFetchFailsOnABrokenKeystore(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, keystore.FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	err := reconcile(&config.Config{Dir: dir}, liveSnapshot([]string{"ts1"}, 1, nil), &out)
	if err == nil {
		t.Fatalf("a broken keystore was treated as a missing one:\n%s", out.String())
	}
}

func TestFetchIsQuietWhenNothingDrifted(t *testing.T) {
	dir := t.TempDir()
	storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 1, "delegated:superRole": 2},
		keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "ts1", Role: keystore.RoleTimestamp, Status: keystore.StatusActive},
		keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
	)

	got := reconcileOutput(t, dir, liveSnapshot([]string{"ts1"}, 1, []string{"d1"}))

	if !strings.Contains(got, "matches the repository") {
		t.Fatalf("a clean keystore was reported as drifted:\n%s", got)
	}
}

// A renewal or a bootstrap promotes no key, so out/ used to keep the spent
// submission: 'verify' then failed on it, and bootstrap left a copy of the
// private online keys behind.
func TestFetchClearsOutputsOnceTheirRootIsLive(t *testing.T) {
	root := func(version int) canonical.Doc {
		return canonical.Doc{"signatures": []any{}, "signed": canonical.Doc{"_type": "root", "version": version}}
	}
	cases := []struct {
		name    string
		file    string
		doc     canonical.Doc
		cleared bool
	}{
		{"faynoSync renewal", "root-metadata.json", root(4), true},
		{"RSTUF renewal", "root-metadata.json", canonical.Doc{"metadata": canonical.Doc{"root": root(4)}}, true},
		{"bootstrap", "bootstrap-payload.json", canonical.Doc{"settings": canonical.Doc{}, "metadata": canonical.Doc{"root": root(1)}}, true},
		{"not submitted yet", "root-metadata.json", root(5), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			outDir := filepath.Join(dir, "out")
			if err := os.MkdirAll(filepath.Join(outDir, "online-keys"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(outDir, "online-keys", "ts1"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := canonical.WriteFile(filepath.Join(outDir, tc.file), tc.doc); err != nil {
				t.Fatal(err)
			}
			storeOnDisk(t, dir, map[string]int{"root": 1, "timestamp": 1, "delegated:superRole": 2},
				keystore.Entry{KeyID: "r1", Role: keystore.RoleRoot, Status: keystore.StatusActive},
				keystore.Entry{KeyID: "ts1", Role: keystore.RoleTimestamp, Status: keystore.StatusActive},
				keystore.Entry{KeyID: "d1", Role: keystore.RoleDelegated, DelegatedRole: "superRole", Status: keystore.StatusActive},
			)

			got := reconcileOutput(t, dir, liveSnapshot([]string{"ts1"}, 1, []string{"d1"}))

			_, err := os.Stat(filepath.Join(outDir, tc.file))
			if gone := os.IsNotExist(err); gone != tc.cleared {
				t.Fatalf("%s removed=%v, want %v:\n%s", tc.file, gone, tc.cleared, got)
			}
			_, err = os.Stat(filepath.Join(outDir, "online-keys"))
			if gone := os.IsNotExist(err); gone != tc.cleared {
				t.Fatalf("out/online-keys removed=%v, want %v", gone, tc.cleared)
			}
		})
	}
}
