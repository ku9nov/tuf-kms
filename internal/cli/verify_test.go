package cli

import (
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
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
