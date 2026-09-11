package keys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

// Vectors produced by the Python scripts that the dashboard generates today.
// Regenerate with: python3 testdata/gen_golden.py
type goldenKey struct {
	KeyType   string `json:"keytype"`
	Scheme    string `json:"scheme"`
	Public    string `json:"public"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func loadGolden(t *testing.T) (map[string]goldenKey, []byte, canonical.Doc) {
	t.Helper()
	dir := filepath.Join("..", "..", "testdata")

	raw, err := os.ReadFile(filepath.Join(dir, "golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden map[string]goldenKey
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}

	wantCanonical, err := os.ReadFile(filepath.Join(dir, "signed.canonical"))
	if err != nil {
		t.Fatal(err)
	}
	signed, err := canonical.DecodeFile(filepath.Join(dir, "signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	return golden, wantCanonical, signed
}

func TestGoldenCanonicalBytes(t *testing.T) {
	_, want, signed := loadGolden(t)

	got, err := canonical.Encode(signed)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("canonical bytes differ from securesystemslib\n got %s\nwant %s", got, want)
	}
}

// Loading a key produced by the Python scripts must yield the same key ID and
// the same public value, otherwise existing installations break on migration.
func TestGoldenKeyIDAndPublicValue(t *testing.T) {
	golden, _, _ := loadGolden(t)

	for alg, want := range golden {
		t.Run(alg, func(t *testing.T) {
			k, err := Load(filepath.Join("..", "..", "testdata", alg+".pem"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if k.Type != want.KeyType || k.Scheme != want.Scheme {
				t.Fatalf("got %s/%s, want %s/%s", k.Type, k.Scheme, want.KeyType, want.Scheme)
			}
			if k.Public != want.Public {
				t.Fatalf("public value differs\n got %q\nwant %q", k.Public, want.Public)
			}
			if k.ID != want.KeyID {
				t.Fatalf("key id differs\n got %s\nwant %s", k.ID, want.KeyID)
			}
		})
	}
}

func TestGoldenPythonSignatureVerifies(t *testing.T) {
	golden, _, signed := loadGolden(t)

	for alg, want := range golden {
		t.Run(alg, func(t *testing.T) {
			if err := Verify(want.KeyType, want.Scheme, want.Public, want.Signature, signed); err != nil {
				t.Fatalf("Python signature rejected: %v", err)
			}
		})
	}
}

func TestGoSignatureVerifiesAgainstGoldenKey(t *testing.T) {
	golden, _, signed := loadGolden(t)

	for alg, want := range golden {
		t.Run(alg, func(t *testing.T) {
			k, err := Load(filepath.Join("..", "..", "testdata", alg+".pem"), nil)
			if err != nil {
				t.Fatal(err)
			}
			sigHex, err := k.Sign(signed)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(want.KeyType, want.Scheme, want.Public, sigHex, signed); err != nil {
				t.Fatalf("our signature rejected: %v", err)
			}
		})
	}
}
