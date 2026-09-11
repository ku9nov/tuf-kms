package metadata

import (
	"fmt"
	"math"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

type Signature struct {
	KeyID string
	Sig   string
}

// Check is one pre-flight question answered locally, so a bad document is
// caught before it reaches the server.
type Check struct {
	Name string
	OK   bool
	Note string
	// A failed Warning does not block submission: the answer is legitimate in
	// some flows and only worth the operator's attention.
	Warning bool
}

type VerifyInput struct {
	Role string
	Doc  canonical.Doc
	// Signatures held in separate files, as the rotation commands emit them.
	Signatures []Signature
	// Keys and role definitions the repository currently trusts.
	TrustedKeys      map[string]PublicKey
	TrustedKeyIDs    []string
	TrustedThreshold int
	TrustedVersion   int64
	Now              time.Time
}

func Verify(in VerifyInput) ([]Check, error) {
	signed, err := canonical.Object(in.Doc, "signed")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", in.Role, err)
	}
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}

	var checks []Check

	version, err := canonical.Int(signed, "version")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", in.Role, err)
	}
	checks = append(checks, Check{
		Name: "version increases",
		OK:   version > in.TrustedVersion,
		Note: fmt.Sprintf("%d -> %d", in.TrustedVersion, version),
	})

	expires, err := canonical.String(signed, "expires")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", in.Role, err)
	}
	expiry, parseErr := ParseExpiry(expires)
	switch {
	case parseErr != nil:
		checks = append(checks, Check{Name: "expiry is valid", OK: false, Note: fmt.Sprintf("cannot parse %q", expires)})
	case !expiry.After(now):
		checks = append(checks, Check{Name: "expiry is valid", OK: false, Note: "already expired: " + expires})
	default:
		// Rounded up, so a document just over the server's ceiling is caught
		// here instead of being rejected after it was pasted into the dashboard.
		days := int(math.Ceil(expiry.Sub(now).Hours() / 24))
		max := MaxExpirationDays(in.Role)
		checks = append(checks, Check{
			Name: "expiry within server limit",
			OK:   days <= max,
			Note: fmt.Sprintf("%d days, limit %d", days, max),
		})
		if min := MinSaneExpirationDays(in.Role); days < min {
			// Root is the only role nothing renews on its own, so a short expiry
			// there is a typo rather than a policy. For the others the server
			// rewrites the value from its own settings at the next re-sign, so a
			// short one is survivable and only worth flagging.
			checks = append(checks, Check{
				Name:    "expiry leaves room to act",
				OK:      false,
				Warning: in.Role != "root",
				Note:    fmt.Sprintf("%d days, expected at least %d for %s", days, min, in.Role),
			})
		}
	}

	// Keys the document itself introduces count too: a root rotation is signed
	// by both the outgoing and the incoming key sets.
	known := map[string]PublicKey{}
	for id, k := range in.TrustedKeys {
		known[id] = k
	}
	for id, k := range keysOfDoc(signed) {
		known[id] = k
	}

	seen := map[string]bool{}
	duplicates := false
	valid := map[string]bool{}
	for _, s := range in.Signatures {
		if seen[s.KeyID] {
			duplicates = true
			continue
		}
		seen[s.KeyID] = true

		k, ok := known[s.KeyID]
		if !ok {
			checks = append(checks, Check{Name: "signature key is known", OK: false, Note: shortID(s.KeyID) + " is not in the key set"})
			continue
		}
		if err := keys.Verify(k.Type, k.Scheme, k.Public, s.Sig, signed); err != nil {
			checks = append(checks, Check{Name: "signature verifies", OK: false, Note: shortID(s.KeyID) + ": " + err.Error()})
			continue
		}
		valid[s.KeyID] = true
	}
	checks = append(checks, Check{Name: "no duplicate signatures", OK: !duplicates})
	checks = append(checks, Check{
		Name: "all signatures verify",
		OK:   len(valid) == len(seen),
		Note: fmt.Sprintf("%d of %d", len(valid), len(seen)),
	})

	if in.TrustedThreshold > 0 {
		count := 0
		for _, id := range in.TrustedKeyIDs {
			if valid[id] {
				count++
			}
		}
		checks = append(checks, Check{
			Name: "threshold met by currently trusted keys",
			OK:   count >= in.TrustedThreshold,
			Note: fmt.Sprintf("%d of %d required", count, in.TrustedThreshold),
		})
	}

	return checks, nil
}

func keysOfDoc(signed canonical.Doc) map[string]PublicKey {
	out := map[string]PublicKey{}

	collect := func(raw any) {
		docs, ok := raw.(map[string]any)
		if !ok {
			return
		}
		for id, v := range docs {
			entry, ok := v.(map[string]any)
			if !ok {
				continue
			}
			keyval, _ := entry["keyval"].(map[string]any)
			public, _ := keyval["public"].(string)
			keytype, _ := entry["keytype"].(string)
			scheme, _ := entry["scheme"].(string)
			if public == "" || keytype == "" {
				continue
			}
			out[id] = PublicKey{ID: id, Type: keytype, Scheme: scheme, Public: public}
		}
	}

	collect(signed["keys"])
	if delegations, ok := signed["delegations"].(map[string]any); ok {
		collect(delegations["keys"])
	}
	return out
}

func shortID(id string) string {
	if len(id) <= 16 {
		return id
	}
	return id[:16] + "..."
}
