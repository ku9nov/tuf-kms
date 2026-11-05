package keys

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"
)

func pemOf(t *testing.T, pub any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// A KMS hands out only the public key; listed in root it has to carry the same
// key ID the generated key of that type would.
func TestParsePublicPEMMatchesGeneratedKeys(t *testing.T) {
	for _, keyType := range []string{"ecdsa", "rsa", "ed25519"} {
		t.Run(keyType, func(t *testing.T) {
			k, err := Generate(keyType)
			if err != nil {
				t.Fatal(err)
			}
			got, err := ParsePublicPEM(pemOf(t, k.priv.Public()))
			if err != nil {
				t.Fatal(err)
			}
			if got.ID != k.ID || got.Type != k.Type || got.Scheme != k.Scheme || got.Public != k.Public {
				t.Fatalf("got %+v, want %+v", got, k)
			}
			if _, err := got.Sign(map[string]any{"a": 1}); err == nil {
				t.Fatal("a public-only key signed")
			}
		})
	}
}

func TestParsePublicPEMRejectsWhatTUFKMSCannotDescribe(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublicPEM(pemOf(t, p384.Public())); err == nil {
		t.Fatal("P-384 accepted, root would name it ecdsa-sha2-nistp256")
	}
	if _, err := ParsePublicPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage accepted")
	}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	if _, err := ParsePublicPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err == nil {
		t.Fatal("a private key was accepted as the public one")
	}
}
