package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/spf13/cobra"
)

func targetsWithDelegation(t *testing.T) canonical.Doc {
	t.Helper()
	doc, err := canonical.Decode([]byte(`{"signed":{"_type":"targets","delegations":{
		"keys":{"k1":{"keytype":"ed25519","scheme":"ed25519","keyval":{"public":"aa"}},
		        "k2":{"keytype":"ed25519","scheme":"ed25519","keyval":{"public":"bb"}}},
		"roles":[{"name":"alpha","keyids":["k1"],"threshold":1},
		         {"name":"beta","keyids":["k2"],"threshold":1}]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}

// A delegated rotation is signed by the keys the new targets document
// introduces, so the role definition has to be read from that document.
func TestDelegationFromDoc(t *testing.T) {
	targets := targetsWithDelegation(t)

	ids, threshold, keySet, ok := delegationFromDoc(targets, "alpha")
	if !ok {
		t.Fatal("alpha not found")
	}
	if len(ids) != 1 || ids[0] != "k1" || threshold != 1 {
		t.Fatalf("got %v threshold %d", ids, threshold)
	}
	if _, present := keySet["k1"]; !present {
		t.Fatal("key material missing")
	}

	if _, _, _, ok := delegationFromDoc(targets, "gamma"); ok {
		t.Fatal("an unknown role must not resolve")
	}
	if _, _, _, ok := delegationFromDoc(canonical.Doc{"signed": map[string]any{}}, "alpha"); ok {
		t.Fatal("targets without delegations must not resolve")
	}
}

func TestDocumentsToVerifySplitsRotationRequests(t *testing.T) {
	request, err := canonical.Decode([]byte(`{"role":"alpha","delegator":"targets","metadata":{
		"targets":{"signed":{"_type":"targets","version":2}},
		"alpha":{"signed":{"_type":"targets","version":3}}}}`))
	if err != nil {
		t.Fatal(err)
	}

	parts := documentsToVerify(request)
	if len(parts) != 2 {
		t.Fatalf("got %d parts, want 2", len(parts))
	}
	if parts[0].role != "alpha" || parts[1].role != "targets" {
		t.Fatalf("got %s and %s", parts[0].role, parts[1].role)
	}
}

func TestDocumentsToVerifyUsesTypeForPlainMetadata(t *testing.T) {
	doc, err := canonical.Decode([]byte(`{"signatures":[],"signed":{"_type":"root","version":1}}`))
	if err != nil {
		t.Fatal(err)
	}

	parts := documentsToVerify(doc)
	if len(parts) != 1 || parts[0].role != "root" {
		t.Fatalf("got %+v", parts)
	}
}

// The state 'bootstrap generate' leaves behind: the payload in out/ and its root,
// alone, in trust/. signers root keys sign it, out of the two root keys.
func bootstrapDir(t *testing.T, signers int) string {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{App: "demo", Admin: "admin", KeyType: "ed25519", Dir: dir}
	if err := cfg.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}

	gen := func(n int) []*keys.Key {
		out := make([]*keys.Key, 0, n)
		for i := 0; i < n; i++ {
			k, err := keys.Generate("ed25519")
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, k)
		}
		return out
	}
	rootKeys := gen(2)
	in := metadata.BootstrapInput{
		AppName:   "demo",
		Root:      metadata.Role{ExpirationDays: 364, Threshold: 2, Keys: publicKeys(rootKeys)},
		Timestamp: metadata.Role{ExpirationDays: 1, Threshold: 1, Keys: publicKeys(gen(1))},
		Snapshot:  metadata.Role{ExpirationDays: 6, Threshold: 1, Keys: publicKeys(gen(1))},
		Targets:   metadata.Role{ExpirationDays: 6, Threshold: 1, Keys: publicKeys(gen(1))},
		Delegation: metadata.Delegation{
			Name: "default", Paths: []string{"admin/demo/*"}, Threshold: 1, Keys: publicKeys(gen(1)),
		},
	}

	root, err := metadata.BuildBootstrapRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	signatures := []any{}
	for _, k := range rootKeys[:signers] {
		sig, err := k.Sign(root["signed"])
		if err != nil {
			t.Fatal(err)
		}
		signatures = append(signatures, canonical.Doc{"keyid": k.ID, "sig": sig})
	}
	root["signatures"] = signatures

	payload, err := metadata.BuildBootstrapPayload(in, root)
	if err != nil {
		t.Fatal(err)
	}
	if err := canonical.WriteFile(filepath.Join(cfg.OutDir(), "bootstrap-payload.json"), payload); err != nil {
		t.Fatal(err)
	}
	if err := canonical.WriteFile(filepath.Join(cfg.TrustDir(), "root.json"), root); err != nil {
		t.Fatal(err)
	}
	return dir
}

func verifyIn(t *testing.T, dir string) (string, error) {
	t.Helper()
	prev := flagDir
	flagDir = dir
	t.Cleanup(func() { flagDir = prev })

	var out bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&out)
	err := runVerify(cmd, "", "")
	return out.String(), err
}

// Right after 'bootstrap generate' there is nothing to trust yet, so the payload
// used to be misread as bare root metadata and trust/ to be required in full.
func TestVerifyChecksABootstrapPayloadAgainstItsOwnRoot(t *testing.T) {
	out, err := verifyIn(t, bootstrapDir(t, 2))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"bootstrap-payload.json", "against the root role it defines", "all signatures verify  (2 of 2)", "threshold met by currently trusted keys  (2 of 2 required)", "All checks passed."} {
		if !strings.Contains(out, want) {
			t.Fatalf("output does not contain %q:\n%s", want, out)
		}
	}
}

func TestVerifyRejectsABootstrapPayloadBelowThreshold(t *testing.T) {
	out, err := verifyIn(t, bootstrapDir(t, 1))
	if err == nil {
		t.Fatalf("a root signed by 1 of 2 required keys passed:\n%s", out)
	}
	if !strings.Contains(out, "FAIL threshold met by currently trusted keys  (1 of 2 required)") {
		t.Fatalf("threshold failure not reported:\n%s", out)
	}
}

func TestBootstrapRootIgnoresRotationRequests(t *testing.T) {
	request := canonical.Doc{"role": "alpha", "metadata": canonical.Doc{"root": canonical.Doc{"signed": canonical.Doc{}}}}
	if _, ok := bootstrapRoot(request); ok {
		t.Fatal("a rotation request was taken for a bootstrap payload")
	}
}
