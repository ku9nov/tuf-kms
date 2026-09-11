package keys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

// Emits Go-generated keys and signatures for testdata/verify_go_output.py to
// check with the Python stack. Opt-in because it needs a Python environment.
//
//	TUF_KMS_XCHECK_DIR=/tmp/xcheck go test ./internal/keys/ -run CrossCheck
//	python3 testdata/verify_go_output.py /tmp/xcheck
func TestEmitCrossCheckBundle(t *testing.T) {
	dir := os.Getenv("TUF_KMS_XCHECK_DIR")
	if dir == "" {
		t.Skip("set TUF_KMS_XCHECK_DIR to emit the bundle")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}

	signed, err := canonical.DecodeFile(filepath.Join("..", "..", "testdata", "signed.json"))
	if err != nil {
		t.Fatal(err)
	}

	out := map[string]any{}
	for _, alg := range algorithms {
		k, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Save(filepath.Join(dir, "go_"+alg+".pem"), nil); err != nil {
			t.Fatal(err)
		}
		sig, err := k.Sign(signed)
		if err != nil {
			t.Fatal(err)
		}
		out[alg] = map[string]any{
			"keytype":   k.Type,
			"scheme":    k.Scheme,
			"public":    k.Public,
			"key_id":    k.ID,
			"signature": sig,
		}
	}

	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go_golden.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote cross-check bundle to %s", dir)
}
