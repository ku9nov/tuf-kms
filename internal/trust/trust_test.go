package trust

import (
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

func TestMetadataURLBuildsPerAppPrefix(t *testing.T) {
	got, err := MetadataURL("http://s3.local:3902/tuf_metadata", "admin", "myapp")
	if err != nil {
		t.Fatal(err)
	}
	want := "http://s3.local:3902/tuf_metadata/admin/myapp/"
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}

	if _, err := MetadataURL("", "admin", "myapp"); err == nil {
		t.Fatal("expected an error when metadata_url is unset")
	}
}

func doc(t *testing.T, body string) canonical.Doc {
	t.Helper()
	d, err := canonical.Decode([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestKeyIDsCoversRootRolesAndDelegations(t *testing.T) {
	snap := &Snapshot{
		Root: doc(t, `{"signed":{"roles":{
			"root":{"keyids":["r1","r2"],"threshold":2},
			"targets":{"keyids":["t1"],"threshold":1},
			"snapshot":{"keyids":["s1"],"threshold":1},
			"timestamp":{"keyids":["ts1"],"threshold":1}}}}`),
		Targets: doc(t, `{"signed":{"delegations":{"keys":{"d1":{},"d2":{}},
			"roles":[{"name":"default","keyids":["d1","d2"],"threshold":1}]}}}`),
	}

	got := snap.KeyIDs()
	want := []string{"d1", "d2", "r1", "r2", "s1", "t1", "ts1"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestKeyIDsToleratesMissingDelegations(t *testing.T) {
	snap := &Snapshot{
		Root:    doc(t, `{"signed":{"roles":{"root":{"keyids":["r1"],"threshold":1}}}}`),
		Targets: doc(t, `{"signed":{"version":1}}`),
	}
	if got := snap.KeyIDs(); len(got) != 1 || got[0] != "r1" {
		t.Fatalf("got %v", got)
	}
}

func TestVersionAndExpires(t *testing.T) {
	snap := &Snapshot{
		Root:      doc(t, `{"signed":{"version":4,"expires":"2027-01-01T00:00:00Z"}}`),
		Delegated: map[string]canonical.Doc{"default": doc(t, `{"signed":{"version":9,"expires":"2026-06-01T00:00:00Z"}}`)},
	}

	if v, err := snap.Version("root"); err != nil || v != 4 {
		t.Fatalf("root version %d, %v", v, err)
	}
	if v, err := snap.Version("default"); err != nil || v != 9 {
		t.Fatalf("default version %d, %v", v, err)
	}
	if e, err := snap.Expires("default"); err != nil || e != "2026-06-01T00:00:00Z" {
		t.Fatalf("default expires %s, %v", e, err)
	}
	if _, err := snap.Version("nope"); err == nil {
		t.Fatal("expected an error for an unknown role")
	}
}

func TestDelegatedNamesAreSorted(t *testing.T) {
	snap := &Snapshot{Delegated: map[string]canonical.Doc{"zeta": {}, "alpha": {}, "mid": {}}}

	got := snap.DelegatedNames()
	want := []string{"alpha", "mid", "zeta"}
	if len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("got %v, want %v", got, want)
	}
}
