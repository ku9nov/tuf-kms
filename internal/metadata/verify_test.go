package metadata

import (
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

func failed(checks []Check) map[string]string {
	out := map[string]string{}
	for _, c := range checks {
		if !c.OK {
			out[c.Name] = c.Note
		}
	}
	return out
}

func verifiableRoot(t *testing.T) (canonical.Doc, *keys.Key, PublicKey) {
	t.Helper()
	k, err := keys.Generate("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	pk := PublicKey{ID: k.ID, Type: k.Type, Scheme: k.Scheme, Public: k.Public}

	doc := canonical.Doc{
		"signatures": []any{},
		"signed": canonical.Doc{
			"_type":        "root",
			"spec_version": specVersion,
			"version":      5,
			"expires":      time.Now().AddDate(0, 0, 200).UTC().Format(timeFormat),
			"keys":         canonical.Doc{k.ID: keyObject(pk)},
			"roles":        canonical.Doc{"root": canonical.Doc{"keyids": []any{k.ID}, "threshold": 1}},
		},
	}
	return doc, k, pk
}

func TestVerifyAcceptsGoodMetadata(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	sig, err := k.Sign(doc["signed"])
	if err != nil {
		t.Fatal(err)
	}

	checks, err := Verify(VerifyInput{
		Role:             "root",
		Doc:              doc,
		Signatures:       []Signature{{KeyID: k.ID, Sig: sig}},
		TrustedKeys:      map[string]PublicKey{k.ID: pk},
		TrustedKeyIDs:    []string{k.ID},
		TrustedThreshold: 1,
		TrustedVersion:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad := failed(checks); len(bad) != 0 {
		t.Fatalf("unexpected failures: %v", bad)
	}
}

func TestVerifyCatchesVersionThatDoesNotIncrease(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	sig, _ := k.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:       []Signature{{KeyID: k.ID, Sig: sig}},
		TrustedKeys:      map[string]PublicKey{k.ID: pk},
		TrustedKeyIDs:    []string{k.ID},
		TrustedThreshold: 1,
		TrustedVersion:   5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := failed(checks)["version increases"]; !ok {
		t.Fatal("a version that does not increase must be reported")
	}
}

func TestVerifyCatchesBrokenSignature(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	sig, _ := k.Sign(doc["signed"])
	broken := "00" + sig[2:]

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:       []Signature{{KeyID: k.ID, Sig: broken}},
		TrustedKeys:      map[string]PublicKey{k.ID: pk},
		TrustedKeyIDs:    []string{k.ID},
		TrustedThreshold: 1,
		TrustedVersion:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := failed(checks)
	if _, ok := bad["signature verifies"]; !ok {
		t.Fatalf("a broken signature must be reported, got %v", bad)
	}
	if _, ok := bad["threshold met by currently trusted keys"]; !ok {
		t.Fatal("a broken signature must not count towards the threshold")
	}
}

func TestVerifyCatchesExpiryBeyondServerLimit(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	doc["signed"].(canonical.Doc)["expires"] = time.Now().AddDate(2, 0, 0).UTC().Format(timeFormat)
	sig, _ := k.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:       []Signature{{KeyID: k.ID, Sig: sig}},
		TrustedKeys:      map[string]PublicKey{k.ID: pk},
		TrustedKeyIDs:    []string{k.ID},
		TrustedThreshold: 1,
		TrustedVersion:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := failed(checks)["expiry within server limit"]; !ok {
		t.Fatal("expiry beyond the server limit must be reported")
	}
}

func TestVerifyCatchesExpiredMetadata(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	doc["signed"].(canonical.Doc)["expires"] = "2020-01-01T00:00:00Z"
	sig, _ := k.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:     []Signature{{KeyID: k.ID, Sig: sig}},
		TrustedKeys:    map[string]PublicKey{k.ID: pk},
		TrustedVersion: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := failed(checks)["expiry is valid"]; !ok {
		t.Fatal("expired metadata must be reported")
	}
}

func TestVerifyCatchesDuplicateSignatures(t *testing.T) {
	doc, k, pk := verifiableRoot(t)
	sig, _ := k.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:       []Signature{{KeyID: k.ID, Sig: sig}, {KeyID: k.ID, Sig: sig}},
		TrustedKeys:      map[string]PublicKey{k.ID: pk},
		TrustedKeyIDs:    []string{k.ID},
		TrustedThreshold: 1,
		TrustedVersion:   4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := failed(checks)["no duplicate signatures"]; !ok {
		t.Fatal("duplicate keyids must be reported")
	}
}

// A root rotation is signed by keys that are not trusted yet; those live in the
// document itself and must still be recognised.
func TestVerifyAcceptsKeysIntroducedByTheDocument(t *testing.T) {
	doc, k, _ := verifiableRoot(t)
	sig, _ := k.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:     []Signature{{KeyID: k.ID, Sig: sig}},
		TrustedKeys:    map[string]PublicKey{},
		TrustedVersion: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if bad := failed(checks); len(bad) != 0 {
		t.Fatalf("unexpected failures: %v", bad)
	}
}

func TestVerifyCatchesUnknownSigner(t *testing.T) {
	doc, _, _ := verifiableRoot(t)
	other, err := keys.Generate("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := other.Sign(doc["signed"])

	checks, err := Verify(VerifyInput{
		Role: "root", Doc: doc,
		Signatures:     []Signature{{KeyID: other.ID, Sig: sig}},
		TrustedKeys:    map[string]PublicKey{},
		TrustedVersion: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := failed(checks)["signature key is known"]; !ok {
		t.Fatal("a signature from a key nobody knows must be reported")
	}
}
