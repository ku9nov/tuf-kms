package metadata

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

func testKeys(t *testing.T, n int) ([]*keys.Key, []PublicKey) {
	t.Helper()
	var (
		ks  []*keys.Key
		pub []PublicKey
	)
	for i := 0; i < n; i++ {
		k, err := keys.Generate("ed25519")
		if err != nil {
			t.Fatal(err)
		}
		ks = append(ks, k)
		pub = append(pub, PublicKey{ID: k.ID, Type: k.Type, Scheme: k.Scheme, Public: k.Public})
	}
	return ks, pub
}

func validInput(t *testing.T) (BootstrapInput, []*keys.Key) {
	t.Helper()
	rootKeys, rootPub := testKeys(t, 2)
	_, tsPub := testKeys(t, 1)
	_, snapPub := testKeys(t, 1)
	_, tgtPub := testKeys(t, 1)
	_, delPub := testKeys(t, 1)

	return BootstrapInput{
		AppName:   "myapp",
		Root:      Role{ExpirationDays: 364, Threshold: 2, Keys: rootPub},
		Timestamp: Role{ExpirationDays: 1, Threshold: 1, Keys: tsPub},
		Snapshot:  Role{ExpirationDays: 6, Threshold: 1, Keys: snapPub},
		Targets:   Role{ExpirationDays: 6, Threshold: 1, Keys: tgtPub},
		Delegation: Delegation{
			Name:      "default",
			Paths:     []string{"admin/myapp/*"},
			Threshold: 1,
			Keys:      delPub,
		},
	}, rootKeys
}

func TestBootstrapRootSignaturesVerify(t *testing.T) {
	in, rootKeys := validInput(t)

	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	for i, k := range rootKeys {
		sig, err := k.Sign(root["signed"])
		if err != nil {
			t.Fatal(err)
		}
		if err := keys.Verify(k.Type, k.Scheme, k.Public, sig, root["signed"]); err != nil {
			t.Fatalf("root key %d signature does not verify: %v", i, err)
		}
	}
}

// The Python generator also put the delegation's keys into root.signed.keys.
// The server reads delegations from the payload's settings instead, so those
// keys only ever sat in root unreferenced, and nothing could remove them later:
// a delegated rotation rewrites targets and never touches root.
func TestBootstrapPutsOnlyTopLevelKeysIntoRoot(t *testing.T) {
	in, _ := validInput(t)

	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	signed := root["signed"].(canonical.Doc)
	keyDocs := signed["keys"].(canonical.Doc)
	if got := len(keyDocs); got != 5 {
		t.Fatalf("root holds %d keys, want 5 (2 root + timestamp + snapshot + targets)", got)
	}
	for _, k := range in.Delegation.Keys {
		if _, ok := keyDocs[k.ID]; ok {
			t.Fatalf("delegation key %s must not be in root.signed.keys", k.ID)
		}
	}

	roles := signed["roles"].(canonical.Doc)
	for _, name := range []string{"root", "timestamp", "snapshot", "targets"} {
		if _, ok := roles[name]; !ok {
			t.Fatalf("role %s missing", name)
		}
	}
	if _, ok := roles["delegations"]; ok {
		t.Fatal("delegations must live in settings, not in root.signed.roles")
	}
}

// The Python scripts derive expiry from the previous value, which keeps an
// already-expired role expired. We always count from now.
func TestBootstrapExpiresCountFromNow(t *testing.T) {
	in, _ := validInput(t)
	in.Now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	got := root["signed"].(canonical.Doc)["expires"].(string)
	want := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, 364).Format(timeFormat)
	if got != want {
		t.Fatalf("expires %s, want %s", got, want)
	}
}

func TestBootstrapRejectsUnsatisfiableThreshold(t *testing.T) {
	in, _ := validInput(t)
	in.Root.Threshold = 3 // only two root keys exist

	if _, err := BuildBootstrapRoot(in); err == nil {
		t.Fatal("expected an error: a threshold above the key count makes root impossible to sign")
	}
}

func TestBootstrapRejectsExpirationBeyondServerLimit(t *testing.T) {
	cases := map[string]func(*BootstrapInput){
		"root":      func(in *BootstrapInput) { in.Root.ExpirationDays = MaxRootExpirationDays + 1 },
		"targets":   func(in *BootstrapInput) { in.Targets.ExpirationDays = MaxTargetsExpirationDays + 1 },
		"snapshot":  func(in *BootstrapInput) { in.Snapshot.ExpirationDays = MaxSnapshotExpirationDays + 1 },
		"timestamp": func(in *BootstrapInput) { in.Timestamp.ExpirationDays = MaxTimestampExpirationDays + 1 },
	}
	for name, apply := range cases {
		t.Run(name, func(t *testing.T) {
			in, _ := validInput(t)
			apply(&in)
			if _, err := BuildBootstrapRoot(in); err == nil {
				t.Fatalf("expected an error for %s beyond the server limit", name)
			}
		})
	}
}

func TestBootstrapPayloadCarriesSignedRoot(t *testing.T) {
	in, rootKeys := validInput(t)

	root, err := BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := rootKeys[0].Sign(root["signed"])
	if err != nil {
		t.Fatal(err)
	}
	root["signatures"] = []any{canonical.Doc{"keyid": rootKeys[0].ID, "sig": sig}}

	payload, err := BuildBootstrapPayload(in, root)
	if err != nil {
		t.Fatal(err)
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := canonical.Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := canonical.Object(decoded, "metadata")
	if err != nil {
		t.Fatal(err)
	}
	gotRoot, err := canonical.Object(meta, "root")
	if err != nil {
		t.Fatal(err)
	}
	if len(gotRoot["signatures"].([]any)) != 1 {
		t.Fatal("payload lost the root signature")
	}
	if got, _ := canonical.String(decoded, "appName"); got != "myapp" {
		t.Fatalf("appName is %q", got)
	}
}
