package metadata

import (
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

func rstufInput(t *testing.T) (BootstrapInput, PublicKey) {
	t.Helper()
	_, rootPub := testKeys(t, 2)
	_, onlinePub := testKeys(t, 1)
	online := onlinePub[0]
	online.OnlineKeyURI = "fn:" + online.ID

	shared := []PublicKey{online}
	return BootstrapInput{
		Root:            Role{ExpirationDays: 364, Threshold: 2, Keys: rootPub},
		Timestamp:       Role{ExpirationDays: 1, Threshold: 1, Keys: shared},
		Snapshot:        Role{ExpirationDays: 6, Threshold: 1, Keys: shared},
		Targets:         Role{ExpirationDays: 6, Threshold: 1, Keys: shared},
		SharedOnlineKey: true,
	}, online
}

func TestBootstrapRootSharesTheRSTUFOnlineKey(t *testing.T) {
	in, online := rstufInput(t)

	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	signed := signedOf(t, root)

	roles, _ := canonical.Object(signed, "roles")
	for _, name := range []string{"timestamp", "snapshot", "targets"} {
		role, _ := canonical.Object(roles, name)
		if ids := stringList(role["keyids"]); len(ids) != 1 || ids[0] != online.ID {
			t.Fatalf("%s keyids %v, want the online key only", name, ids)
		}
	}
	keyDocs, _ := canonical.Object(signed, "keys")
	if len(keyDocs) != 3 {
		t.Fatalf("root lists %d keys, want 2 root + 1 online", len(keyDocs))
	}
	doc, _ := canonical.Object(keyDocs, online.ID)
	if uri, _ := canonical.String(doc, "x-rstuf-online-key-uri"); uri != "fn:"+online.ID {
		t.Fatalf("online key uri %q, the worker could not load the key", uri)
	}
}

// Without the RSTUF switch a shared key is still the generator bug it used to be.
func TestBootstrapRootRefusesSharedKeysForFaynoSync(t *testing.T) {
	in, _ := rstufInput(t)
	in.SharedOnlineKey = false

	if _, err := BuildBootstrapRoot(in); err == nil {
		t.Fatal("one key in three roles was accepted without SharedOnlineKey")
	}
}

func TestBootstrapRootNeverSharesARootKey(t *testing.T) {
	in, _ := rstufInput(t)
	in.Timestamp.Keys = []PublicKey{in.Root.Keys[0]}

	if _, err := BuildBootstrapRoot(in); err == nil {
		t.Fatal("a root key was accepted as the online key")
	}
}

func TestRSTUFBootstrapPayloadUsesHashBins(t *testing.T) {
	in, _ := rstufInput(t)
	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}

	payload, err := BuildRSTUFBootstrapPayload(in, BinsRole{Count: 256, ExpirationDays: 1}, root)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := payload["appName"]; ok {
		t.Fatal("appName is faynoSync's field")
	}
	settings, _ := canonical.Object(payload, "settings")
	roles, _ := canonical.Object(settings, "roles")
	if _, ok := roles["delegations"]; ok {
		t.Fatal("RSTUF accepts exactly one of bins and delegations")
	}
	bins, err := canonical.Object(roles, "bins")
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := canonical.Int(bins, "number_of_delegated_bins"); n != 256 {
		t.Fatalf("number_of_delegated_bins %d", n)
	}
	if d, _ := canonical.Int(bins, "expiration"); d != 1 {
		t.Fatalf("bins expiration %d", d)
	}
	meta, _ := canonical.Object(payload, "metadata")
	if _, err := canonical.Object(meta, "root"); err != nil {
		t.Fatal("payload carries no root")
	}
}

func TestBinsMustBeAPowerOfTwoInRSTUFRange(t *testing.T) {
	for _, n := range []int{0, 1, 3, 100, 32768} {
		if err := (BinsRole{Count: n, ExpirationDays: 1}).Validate(); err == nil {
			t.Fatalf("%d bins accepted", n)
		}
	}
	for _, n := range []int{2, 256, 16384} {
		if err := (BinsRole{Count: n, ExpirationDays: 1}).Validate(); err != nil {
			t.Fatalf("%d bins rejected: %v", n, err)
		}
	}
}

// RSTUF's worker takes timestamp's key as the online key and signs every online
// role with it, so all three have to move together.
func TestBuildRootReplacesTheSharedOnlineKeyEverywhere(t *testing.T) {
	in, old := rstufInput(t)
	current, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	rootBefore, _ := canonical.Encode(signedOf(t, current)["roles"].(canonical.Doc)["root"])

	fresh := newKeys(t, 1)
	fresh[0].OnlineKeyURI = "fn:" + fresh[0].ID
	next, err := BuildRoot(current, RootChange{
		Role:       "timestamp",
		AlsoRoles:  []string{"snapshot", "targets"},
		NewKeys:    fresh,
		Threshold:  1,
		KeepExpiry: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	signed := signedOf(t, next)
	roles, _ := canonical.Object(signed, "roles")
	for _, name := range []string{"timestamp", "snapshot", "targets"} {
		role, _ := canonical.Object(roles, name)
		if ids := stringList(role["keyids"]); len(ids) != 1 || ids[0] != fresh[0].ID {
			t.Fatalf("%s keyids %v, want the new online key", name, ids)
		}
	}
	keyDocs, _ := canonical.Object(signed, "keys")
	if _, ok := keyDocs[old.ID]; ok {
		t.Fatal("the replaced online key is still trusted")
	}
	doc, _ := canonical.Object(keyDocs, fresh[0].ID)
	if uri, _ := canonical.String(doc, "x-rstuf-online-key-uri"); uri != "fn:"+fresh[0].ID {
		t.Fatalf("new online key uri %q", uri)
	}
	if rootAfter, _ := canonical.Encode(roles["root"]); string(rootAfter) != string(rootBefore) {
		t.Fatal("rotating the online key changed the root role")
	}
}
