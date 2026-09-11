package keys

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/hex"
	"fmt"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/sigstore/sigstore/pkg/signature"
	tufmeta "github.com/theupdateframework/go-tuf/v2/metadata"
)

// Verify mirrors how faynoSync verifies signatures (go-tuf metadata.VerifyDelegate),
// so a signature accepted here is accepted there.
func Verify(keyType, scheme, public, sigHex string, signed any) error {
	key := &tufmeta.Key{Type: keyType, Scheme: scheme}
	key.Value.PublicKey = public

	pub, err := key.ToPublicKey()
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}

	hash := crypto.Hash(0)
	if keyType != tufmeta.KeyTypeEd25519 {
		hash = crypto.SHA256
	}

	var verifier signature.Verifier
	if keyType == tufmeta.KeyTypeRSASSA_PSS_SHA256 {
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("key is declared rsa but holds %T", pub)
		}
		verifier, err = signature.LoadRSAPSSVerifier(rsaPub, hash, &rsa.PSSOptions{Hash: crypto.SHA256})
	} else {
		verifier, err = signature.LoadVerifier(pub, hash)
	}
	if err != nil {
		return fmt.Errorf("load verifier: %w", err)
	}

	payload, err := canonical.Encode(signed)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return fmt.Errorf("signature is not hex: %w", err)
	}

	if err := verifier.VerifySignature(bytes.NewReader(sig), bytes.NewReader(payload)); err != nil {
		return fmt.Errorf("signature does not verify: %w", err)
	}
	return nil
}
