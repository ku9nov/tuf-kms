package metadata

import (
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

func currentRoot(t *testing.T) (canonical.Doc, map[string]PublicKey) {
	t.Helper()

	made := map[string]PublicKey{}
	keyDocs := canonical.Doc{}
	roles := canonical.Doc{}

	for _, role := range []string{"root", "timestamp", "snapshot", "targets"} {
		k, err := keys.Generate("ed25519")
		if err != nil {
			t.Fatal(err)
		}
		pk := PublicKey{ID: k.ID, Type: k.Type, Scheme: k.Scheme, Public: k.Public}
		made[role] = pk
		keyDocs[k.ID] = keyObject(pk)
		roles[role] = canonical.Doc{"keyids": []any{k.ID}, "threshold": 1}
	}

	return canonical.Doc{
		"signatures": []any{},
		"signed": canonical.Doc{
			"_type":               "root",
			"spec_version":        specVersion,
			"version":             3,
			"expires":             "2027-01-01T00:00:00Z",
			"consistent_snapshot": true,
			"keys":                keyDocs,
			"roles":               roles,
		},
	}, made
}

func newKeys(t *testing.T, n int) []PublicKey {
	t.Helper()
	var out []PublicKey
	for i := 0; i < n; i++ {
		k, err := keys.Generate("ed25519")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, PublicKey{ID: k.ID, Type: k.Type, Scheme: k.Scheme, Public: k.Public})
	}
	return out
}

func signedOf(t *testing.T, doc canonical.Doc) canonical.Doc {
	t.Helper()
	s, err := canonical.Object(doc, "signed")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBuildRootBumpsVersionAndReplacesKeys(t *testing.T) {
	current, old := currentRoot(t)
	replacement := newKeys(t, 2)

	next, err := BuildRoot(current, RootChange{Role: "root", NewKeys: replacement, Threshold: 2, ExpirationDays: 300})
	if err != nil {
		t.Fatal(err)
	}

	signed := signedOf(t, next)
	if v, _ := canonical.Int(signed, "version"); v != 4 {
		t.Fatalf("version is %d, want 4", v)
	}

	roles := signed["roles"].(canonical.Doc)
	rootRole := roles["root"].(canonical.Doc)
	if got := stringList(rootRole["keyids"]); len(got) != 2 || got[0] != replacement[0].ID {
		t.Fatalf("root keyids are %v", got)
	}
	if rootRole["threshold"] != 2 {
		t.Fatalf("threshold is %v", rootRole["threshold"])
	}

	keyDocs := signed["keys"].(canonical.Doc)
	if _, stillThere := keyDocs[old["root"].ID]; stillThere {
		t.Fatal("the replaced root key is still in signed.keys")
	}
	for _, k := range replacement {
		if _, ok := keyDocs[k.ID]; !ok {
			t.Fatalf("new key %s missing from signed.keys", k.ID)
		}
	}
	if len(next["signatures"].([]any)) != 0 {
		t.Fatal("the new document must be unsigned")
	}
}

func TestBuildRootDoesNotTouchTheInput(t *testing.T) {
	current, old := currentRoot(t)
	before, err := canonical.Encode(current)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 300}); err != nil {
		t.Fatal(err)
	}

	after, err := canonical.Encode(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("BuildRoot mutated the document it was given")
	}
	if _, ok := signedOf(t, current)["keys"].(canonical.Doc)[old["root"].ID]; !ok {
		t.Fatal("the original lost a key")
	}
}

func TestBuildRootKeepsRootRoleWhenRotatingAnotherRole(t *testing.T) {
	current, old := currentRoot(t)

	next, err := BuildRoot(current, RootChange{Role: "targets", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 300})
	if err != nil {
		t.Fatal(err)
	}

	roles := signedOf(t, next)["roles"].(canonical.Doc)
	rootRole := roles["root"].(canonical.Doc)
	if got := stringList(rootRole["keyids"]); len(got) != 1 || got[0] != old["root"].ID {
		t.Fatalf("root role changed: %v", got)
	}
	if _, ok := signedOf(t, next)["keys"].(canonical.Doc)[old["root"].ID]; !ok {
		t.Fatal("the root key was dropped while rotating targets")
	}
	if _, ok := signedOf(t, next)["keys"].(canonical.Doc)[old["targets"].ID]; ok {
		t.Fatal("the replaced targets key is still present")
	}
}

// A key shared by two roles must survive when only one of them is rotated.
func TestBuildRootKeepsKeyStillUsedByAnotherRole(t *testing.T) {
	current, old := currentRoot(t)

	signed := signedOf(t, current)
	roles := signed["roles"].(canonical.Doc)
	roles["snapshot"] = canonical.Doc{"keyids": []any{old["targets"].ID}, "threshold": 1}

	next, err := BuildRoot(current, RootChange{Role: "targets", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 300})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := signedOf(t, next)["keys"].(canonical.Doc)[old["targets"].ID]; !ok {
		t.Fatal("a key still used by snapshot was removed")
	}
}

func TestBuildRootExpiryCountsFromNow(t *testing.T) {
	current, _ := currentRoot(t)
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	next, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 100, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	got, _ := canonical.String(signedOf(t, next), "expires")
	want := now.AddDate(0, 0, 100).Format(timeFormat)
	if got != want {
		t.Fatalf("expires %s, want %s", got, want)
	}
}

func TestBuildRootKeepExpiryCarriesItOverVerbatim(t *testing.T) {
	current, _ := currentRoot(t)
	signedOf(t, current)["expires"] = "2027-10-08T12:02:57Z"
	now := time.Date(2026, 10, 9, 12, 9, 47, 0, time.UTC)

	next, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 1, KeepExpiry: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := canonical.String(signedOf(t, next), "expires"); got != "2027-10-08T12:02:57Z" {
		t.Fatalf("expires %s, want it unchanged", got)
	}
}

// Carried over from expired metadata, a kept expiry would publish a dead root.
func TestBuildRootKeepExpiryRefusesExpiredRoot(t *testing.T) {
	current, _ := currentRoot(t)
	signedOf(t, current)["expires"] = "2020-01-01T00:00:00Z"
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	if _, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 1, KeepExpiry: true, Now: now}); err == nil {
		t.Fatal("an expired root's expiry was kept")
	}
}

// Rotating metadata that already expired must produce something valid.
func TestBuildRootRecoversFromExpiredMetadata(t *testing.T) {
	current, _ := currentRoot(t)
	signedOf(t, current)["expires"] = "2020-01-01T00:00:00Z"
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	next, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 100, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := canonical.String(signedOf(t, next), "expires")
	if got <= "2026" {
		t.Fatalf("expires %s is not in the future", got)
	}
}

func TestBuildRootRejectsUnsatisfiableThreshold(t *testing.T) {
	current, _ := currentRoot(t)

	_, err := BuildRoot(current, RootChange{Role: "root", NewKeys: newKeys(t, 1), Threshold: 2, ExpirationDays: 300})
	if err == nil {
		t.Fatal("expected an error: threshold 2 with a single key locks root out")
	}
}

func TestBuildRootRejectsKeyIDThatDoesNotMatchMaterial(t *testing.T) {
	current, _ := currentRoot(t)
	bad := newKeys(t, 1)
	bad[0].ID = "0000000000000000000000000000000000000000000000000000000000000000"

	if _, err := BuildRoot(current, RootChange{Role: "root", NewKeys: bad, Threshold: 1, ExpirationDays: 300}); err == nil {
		t.Fatal("expected an error for a key ID that does not match its public material")
	}
}

func TestBuildRootRejectsDuplicateKeys(t *testing.T) {
	current, _ := currentRoot(t)
	k := newKeys(t, 1)

	if _, err := BuildRoot(current, RootChange{Role: "root", NewKeys: []PublicKey{k[0], k[0]}, Threshold: 2, ExpirationDays: 300}); err == nil {
		t.Fatal("expected an error for a duplicated key")
	}
}

func TestBuildRootRejectsUnknownRole(t *testing.T) {
	current, _ := currentRoot(t)

	if _, err := BuildRoot(current, RootChange{Role: "nope", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 300}); err == nil {
		t.Fatal("expected an error for a role that is not in root")
	}
}

// Bootstrap used to put the delegation's keys in root, where no role refers to
// them and no rotation can reach them. Rebuilding root is the only chance to
// sweep them out of an existing repository.
func TestBuildRootDropsKeysNoRoleRefersTo(t *testing.T) {
	current, _ := currentRoot(t)
	signed := signedOf(t, current)
	orphans := newKeys(t, 2)
	for _, k := range orphans {
		signed["keys"].(canonical.Doc)[k.ID] = keyObject(k)
	}

	next, err := BuildRoot(current, RootChange{
		Role:           "timestamp",
		NewKeys:        newKeys(t, 1),
		Threshold:      1,
		ExpirationDays: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	keyDocs := signedOf(t, next)["keys"].(canonical.Doc)
	for _, k := range orphans {
		if _, ok := keyDocs[k.ID]; ok {
			t.Fatalf("orphan key %s survived the rebuild", k.ID)
		}
	}

	roles := signedOf(t, next)["roles"].(canonical.Doc)
	for name, v := range roles {
		for _, id := range stringList(v.(canonical.Doc)["keyids"]) {
			if _, ok := keyDocs[id]; !ok {
				t.Fatalf("role %s refers to key %s that was dropped", name, id)
			}
		}
	}
}
