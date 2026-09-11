package metadata

import (
	"fmt"
	"math"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

type DelegatedChange struct {
	Role           string
	NewKeys        []PublicKey
	Threshold      int
	ExpirationDays int
	Now            time.Time
}

// BuildTargets replaces the keys of one delegated role inside targets metadata.
func BuildTargets(currentTargets canonical.Doc, ch DelegatedChange) (canonical.Doc, error) {
	if ch.Role == "" {
		return nil, fmt.Errorf("delegated role name is empty")
	}
	if err := CheckThreshold(ch.Role, ch.Threshold, len(ch.NewKeys)); err != nil {
		return nil, err
	}
	if err := CheckExpiration("targets", ch.ExpirationDays); err != nil {
		return nil, err
	}

	currentSigned, err := canonical.Object(currentTargets, "signed")
	if err != nil {
		return nil, fmt.Errorf("current targets: %w", err)
	}
	if t, _ := canonical.String(currentSigned, "_type"); t != "targets" {
		return nil, fmt.Errorf("expected targets metadata, got _type %q", t)
	}
	signed := canonical.CopyDoc(currentSigned)

	version, err := canonical.Int(signed, "version")
	if err != nil {
		return nil, fmt.Errorf("current targets: %w", err)
	}
	signed["version"] = version + 1

	expires, err := nextExpiry(signed, ch.Now, ch.ExpirationDays)
	if err != nil {
		return nil, err
	}
	signed["expires"] = expires

	delegations, err := canonical.Object(signed, "delegations")
	if err != nil {
		return nil, fmt.Errorf("targets has no delegations: %w", err)
	}
	keyDocs, err := canonical.Object(delegations, "keys")
	if err != nil {
		return nil, fmt.Errorf("targets delegations: %w", err)
	}
	roles, ok := delegations["roles"].([]any)
	if !ok {
		return nil, fmt.Errorf("targets delegations.roles is not an array")
	}

	var entry canonical.Doc
	for _, r := range roles {
		role, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := role["name"].(string); name == ch.Role {
			entry = role
			break
		}
	}
	if entry == nil {
		return nil, fmt.Errorf("delegated role %q is not listed in targets delegations", ch.Role)
	}

	oldIDs := stringList(entry["keyids"])
	usedElsewhere := delegatedKeyIDsExcept(roles, ch.Role)
	for _, id := range oldIDs {
		if usedElsewhere[id] {
			continue
		}
		delete(keyDocs, id)
	}

	newIDs := make([]any, 0, len(ch.NewKeys))
	seen := map[string]bool{}
	for _, k := range ch.NewKeys {
		want, err := keys.KeyID(k.Type, k.Scheme, k.Public)
		if err != nil {
			return nil, err
		}
		if want != k.ID {
			return nil, fmt.Errorf("key %s does not match its public material (computed %s)", k.ID, want)
		}
		if seen[k.ID] {
			return nil, fmt.Errorf("key %s is listed twice", k.ID)
		}
		seen[k.ID] = true

		keyDocs[k.ID] = keyObject(k)
		newIDs = append(newIDs, k.ID)
	}

	entry["keyids"] = newIDs
	entry["threshold"] = ch.Threshold

	return canonical.Doc{"signatures": []any{}, "signed": signed}, nil
}

// BuildDelegated bumps the delegated role's own metadata so it can be re-signed
// with the new keys. Its targets payload is left alone.
func BuildDelegated(currentDelegated canonical.Doc, expirationDays int, now time.Time) (canonical.Doc, error) {
	if err := CheckExpiration("delegated", expirationDays); err != nil {
		return nil, err
	}

	currentSigned, err := canonical.Object(currentDelegated, "signed")
	if err != nil {
		return nil, fmt.Errorf("current delegated metadata: %w", err)
	}
	if t, _ := canonical.String(currentSigned, "_type"); t != "targets" {
		return nil, fmt.Errorf("expected delegated targets metadata, got _type %q", t)
	}
	signed := canonical.CopyDoc(currentSigned)

	version, err := canonical.Int(signed, "version")
	if err != nil {
		return nil, fmt.Errorf("current delegated metadata: %w", err)
	}
	signed["version"] = version + 1

	expires, err := nextExpiry(signed, now, expirationDays)
	if err != nil {
		return nil, err
	}
	signed["expires"] = expires

	return canonical.Doc{"signatures": []any{}, "signed": signed}, nil
}

// BuildRotationRequest is the body of POST /tuf/v1/metadata/delegated/rotate.
func BuildRotationRequest(role string, targets, delegated canonical.Doc) canonical.Doc {
	return canonical.Doc{
		"role":      role,
		"delegator": "targets",
		"metadata": canonical.Doc{
			"targets": targets,
			role:      delegated,
		},
	}
}

func delegatedKeyIDsExcept(roles []any, skip string) map[string]bool {
	used := map[string]bool{}
	for _, r := range roles {
		role, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := role["name"].(string); name == skip {
			continue
		}
		for _, id := range stringList(role["keyids"]) {
			used[id] = true
		}
	}
	return used
}

// ParseExpiry accepts the form TUF metadata uses and plain RFC3339.
func ParseExpiry(expires string) (time.Time, error) {
	if t, err := time.Parse(timeFormat, expires); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.RFC3339, expires)
	if err != nil {
		return time.Time{}, fmt.Errorf("cannot parse expires %q: %w", expires, err)
	}
	return t, nil
}

// RemainingDays is the default expiry for a rotation: keep the lifetime the
// role already has, instead of inventing a number that contradicts the app's
// configured interval.
func RemainingDays(expires string, now time.Time) int {
	if now.IsZero() {
		now = time.Now()
	}
	t, err := ParseExpiry(expires)
	if err != nil {
		return 1
	}
	days := int(math.Ceil(t.Sub(now).Hours() / 24))
	if days < MinExpirationDays {
		return MinExpirationDays
	}
	return days
}
