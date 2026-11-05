package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/youmark/pkcs8"
)

const rsaBits = 3072

type Key struct {
	ID     string
	Type   string // ed25519 | rsa | ecdsa
	Scheme string
	Public string // hex for ed25519, PEM SubjectPublicKeyInfo for rsa and ecdsa

	priv crypto.Signer
}

func Scheme(keyType string) (string, error) {
	switch keyType {
	case "ed25519":
		return "ed25519", nil
	case "rsa":
		return "rsassa-pss-sha256", nil
	case "ecdsa":
		return "ecdsa-sha2-nistp256", nil
	}
	return "", fmt.Errorf("unsupported key type %q, allowed: ed25519, rsa, ecdsa", keyType)
}

// KeyID is sha256 over the canonical form of the public key object.
// Must stay identical to go-tuf metadata.Key.ID(), which is what the server uses.
func KeyID(keyType, scheme, public string) (string, error) {
	b, err := canonical.Encode(map[string]any{
		"keytype": keyType,
		"scheme":  scheme,
		"keyval":  map[string]any{"public": public},
	})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func Generate(keyType string) (*Key, error) {
	scheme, err := Scheme(keyType)
	if err != nil {
		return nil, err
	}

	var signer crypto.Signer
	switch keyType {
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ed25519 key: %w", err)
		}
		signer = priv
	case "rsa":
		priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
		if err != nil {
			return nil, fmt.Errorf("generate rsa key: %w", err)
		}
		signer = priv
	case "ecdsa":
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ecdsa key: %w", err)
		}
		signer = priv
	}

	return newKey(signer, keyType, scheme)
}

func newKey(signer crypto.Signer, keyType, scheme string) (*Key, error) {
	public, err := publicValue(signer.Public())
	if err != nil {
		return nil, err
	}
	id, err := KeyID(keyType, scheme, public)
	if err != nil {
		return nil, err
	}
	return &Key{ID: id, Type: keyType, Scheme: scheme, Public: public, priv: signer}, nil
}

func publicValue(pub crypto.PublicKey) (string, error) {
	if ed, ok := pub.(ed25519.PublicKey); ok {
		return hex.EncodeToString(ed), nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("marshal public key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// Sign signs the canonical form of the "signed" object and returns hex.
func (k *Key) Sign(signed any) (string, error) {
	payload, err := canonical.Encode(signed)
	if err != nil {
		return "", err
	}

	switch priv := k.priv.(type) {
	case ed25519.PrivateKey:
		return hex.EncodeToString(ed25519.Sign(priv, payload)), nil

	case *rsa.PrivateKey:
		digest := sha256.Sum256(payload)
		// SaltLengthEqualsHash matches the Python scripts; go-tuf verifies with
		// SaltLengthAuto so it accepts this.
		sig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
			Hash:       crypto.SHA256,
		})
		if err != nil {
			return "", fmt.Errorf("rsa sign: %w", err)
		}
		return hex.EncodeToString(sig), nil

	case *ecdsa.PrivateKey:
		digest := sha256.Sum256(payload)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
		if err != nil {
			return "", fmt.Errorf("ecdsa sign: %w", err)
		}
		return hex.EncodeToString(sig), nil
	}

	return "", fmt.Errorf("key %s has an unsupported private key type", k.ID)
}

func (k *Key) Save(path string, passphrase []byte) error {
	var (
		der []byte
		typ string
		err error
	)
	if len(passphrase) > 0 {
		der, err = pkcs8.MarshalPrivateKey(k.priv, passphrase, nil)
		typ = "ENCRYPTED PRIVATE KEY"
	} else {
		der, err = x509.MarshalPKCS8PrivateKey(k.priv)
		typ = "PRIVATE KEY"
	}
	if err != nil {
		return fmt.Errorf("marshal private key %s: %w", k.ID, err)
	}

	block := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func Load(path string, passphrase []byte) (*Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not a PEM file", path)
	}

	var parsed any
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		if len(passphrase) == 0 {
			return nil, fmt.Errorf("%s is encrypted but no passphrase was given", path)
		}
		parsed, err = pkcs8.ParsePKCS8PrivateKey(block.Bytes, passphrase)
	} else {
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s does not hold a signing key", path)
	}

	keyType, err := typeOf(signer.Public())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	scheme, err := Scheme(keyType)
	if err != nil {
		return nil, err
	}
	return newKey(signer, keyType, scheme)
}

// ParsePublicPEM describes a key whose private half lives elsewhere, e.g. in a
// KMS, so it can be listed in root. The result cannot sign. Only what Scheme
// names is accepted: a P-384 key would need a scheme tuf-kms does not write.
func ParsePublicPEM(data []byte) (*Key, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("not a PEM file")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	if ec, ok := pub.(*ecdsa.PublicKey); ok && ec.Curve != elliptic.P256() {
		return nil, fmt.Errorf("ecdsa curve %s is not supported, only P-256 (ecdsa-sha2-nistp256)", ec.Curve.Params().Name)
	}
	keyType, err := typeOf(pub)
	if err != nil {
		return nil, err
	}
	scheme, err := Scheme(keyType)
	if err != nil {
		return nil, err
	}
	public, err := publicValue(pub)
	if err != nil {
		return nil, err
	}
	id, err := KeyID(keyType, scheme, public)
	if err != nil {
		return nil, err
	}
	return &Key{ID: id, Type: keyType, Scheme: scheme, Public: public}, nil
}

func typeOf(pub crypto.PublicKey) (string, error) {
	switch pub.(type) {
	case ed25519.PublicKey:
		return "ed25519", nil
	case *rsa.PublicKey:
		return "rsa", nil
	case *ecdsa.PublicKey:
		return "ecdsa", nil
	}
	return "", fmt.Errorf("unsupported key type %T", pub)
}
