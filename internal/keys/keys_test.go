package keys

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	tufmeta "github.com/theupdateframework/go-tuf/v2/metadata"
)

var algorithms = []string{"ed25519", "rsa", "ecdsa"}

// The key ID we compute must equal the one go-tuf computes, because faynoSync
// looks keys up by that ID.
func TestKeyIDMatchesGoTUF(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			k, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}

			ref := &tufmeta.Key{Type: k.Type, Scheme: k.Scheme}
			ref.Value.PublicKey = k.Public

			want, err := ref.ID()
			if err != nil {
				t.Fatal(err)
			}
			if k.ID != want {
				t.Fatalf("key id mismatch\n got %s\nwant %s", k.ID, want)
			}
		})
	}
}

// go-tuf must be able to turn our public value back into a usable key.
func TestPublicValueParsesInGoTUF(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			k, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			ref := &tufmeta.Key{Type: k.Type, Scheme: k.Scheme}
			ref.Value.PublicKey = k.Public
			if _, err := ref.ToPublicKey(); err != nil {
				t.Fatalf("go-tuf rejected our public value: %v", err)
			}
		})
	}
}

// Full round trip through go-tuf verification: our signature over the canonical
// "signed" object must satisfy go-tuf's own VerifyDelegate.
func TestSignatureVerifiesInGoTUF(t *testing.T) {
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			k, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}

			root := tufmeta.Root(time.Now().AddDate(1, 0, 0))
			ref := &tufmeta.Key{Type: k.Type, Scheme: k.Scheme}
			ref.Value.PublicKey = k.Public
			if err := root.Signed.AddKey(ref, "root"); err != nil {
				t.Fatal(err)
			}

			// Sign exactly what we would sign in production: the raw "signed" map.
			raw, err := json.Marshal(root.Signed)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := canonical.Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			sigHex, err := k.Sign(signed)
			if err != nil {
				t.Fatal(err)
			}
			sigBytes, err := hex.DecodeString(sigHex)
			if err != nil {
				t.Fatal(err)
			}

			keyID, err := ref.ID()
			if err != nil {
				t.Fatal(err)
			}
			root.Signatures = append(root.Signatures, tufmeta.Signature{
				KeyID:     keyID,
				Signature: sigBytes,
			})

			if err := root.VerifyDelegate("root", root); err != nil {
				t.Fatalf("go-tuf rejected our signature: %v", err)
			}
		})
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	for _, alg := range algorithms {
		for _, pass := range [][]byte{nil, []byte("correct horse battery staple")} {
			name := alg + "/plain"
			if len(pass) > 0 {
				name = alg + "/encrypted"
			}
			t.Run(name, func(t *testing.T) {
				k, err := Generate(alg)
				if err != nil {
					t.Fatal(err)
				}
				path := t.TempDir() + "/" + k.ID
				if err := k.Save(path, pass); err != nil {
					t.Fatal(err)
				}
				loaded, err := Load(path, pass)
				if err != nil {
					t.Fatal(err)
				}
				if loaded.ID != k.ID {
					t.Fatalf("id changed: %s -> %s", k.ID, loaded.ID)
				}
				if loaded.Public != k.Public {
					t.Fatal("public value changed on round trip")
				}
			})
		}
	}
}

func TestLoadEncryptedWithoutPassphraseFails(t *testing.T) {
	k, err := Generate("ed25519")
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir() + "/" + k.ID
	if err := k.Save(path, []byte("secret")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, nil); err == nil {
		t.Fatal("expected an error when loading an encrypted key without a passphrase")
	}
}
