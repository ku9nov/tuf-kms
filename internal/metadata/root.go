package metadata

import (
	"fmt"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/keys"
)

// RootChange replaces the keys of exactly one role inside root metadata.
// Role "root" rotates the root keys themselves; any other role leaves the root
// role untouched.
type RootChange struct {
	Role string
	// Roles that take the same new keys as Role, replacing theirs: RSTUF's
	// single online key covers timestamp, snapshot and targets at once.
	AlsoRoles      []string
	NewKeys        []PublicKey
	Threshold      int
	ExpirationDays int
	KeepExpiry     bool
	Now            time.Time
}

// BuildRoot returns the new, unsigned root document.
func BuildRoot(current canonical.Doc, ch RootChange) (canonical.Doc, error) {
	if ch.Role == "" {
		return nil, fmt.Errorf("role is empty")
	}
	if len(ch.NewKeys) == 0 {
		return nil, fmt.Errorf("no new keys for role %s", ch.Role)
	}
	if err := CheckThreshold(ch.Role, ch.Threshold, len(ch.NewKeys)); err != nil {
		return nil, err
	}
	if !ch.KeepExpiry {
		if err := CheckExpiration("root", ch.ExpirationDays); err != nil {
			return nil, err
		}
	}

	currentSigned, err := canonical.Object(current, "signed")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}
	// A deep copy: the Python scripts used a shallow one and mutated the
	// document they were given.
	signed := canonical.CopyDoc(currentSigned)

	version, err := canonical.Int(signed, "version")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}
	signed["version"] = version + 1

	if ch.KeepExpiry {
		if err := checkStillValid(signed, ch.Now); err != nil {
			return nil, err
		}
	} else {
		expires, err := nextExpiry(signed, ch.Now, ch.ExpirationDays)
		if err != nil {
			return nil, err
		}
		signed["expires"] = expires
	}

	roles, err := canonical.Object(signed, "roles")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}
	changed := append([]string{ch.Role}, ch.AlsoRoles...)
	targets := make([]canonical.Doc, 0, len(changed))
	for _, name := range changed {
		target, err := canonical.Object(roles, name)
		if err != nil {
			return nil, fmt.Errorf("current root has no role %q: %w", name, err)
		}
		targets = append(targets, target)
	}
	rootRoleBefore, err := canonical.Encode(roles["root"])
	if err != nil {
		return nil, err
	}

	keyStore, err := canonical.Object(signed, "keys")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}

	usedElsewhere := keyIDsOfOtherRoles(roles, changed)
	for _, target := range targets {
		for _, id := range stringList(target["keyids"]) {
			if usedElsewhere[id] {
				continue
			}
			delete(keyStore, id)
		}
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
			return nil, fmt.Errorf("key %s is listed twice for role %s", k.ID, ch.Role)
		}
		seen[k.ID] = true

		keyStore[k.ID] = keyObject(k)
		newIDs = append(newIDs, k.ID)
	}

	for _, target := range targets {
		target["keyids"] = append([]any(nil), newIDs...)
		target["threshold"] = ch.Threshold
	}
	dropOrphanKeys(keyStore, roles)

	if !contains(changed, "root") {
		after, err := canonical.Encode(roles["root"])
		if err != nil {
			return nil, err
		}
		if string(after) != string(rootRoleBefore) {
			return nil, fmt.Errorf("rotating %s must not change the root role", ch.Role)
		}
	}

	return canonical.Doc{"signatures": []any{}, "signed": signed}, nil
}

// RenewRoot advances only the version and the expiry. Keys, thresholds and
// roles are untouched, so the signatures of the keys root already has satisfy
// both the outgoing and the incoming document, and no key is replaced.
func RenewRoot(current canonical.Doc, expirationDays int, now time.Time) (canonical.Doc, error) {
	if err := CheckExpiration("root", expirationDays); err != nil {
		return nil, err
	}

	currentSigned, err := canonical.Object(current, "signed")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}
	if t, _ := canonical.String(currentSigned, "_type"); t != "root" {
		return nil, fmt.Errorf("expected root metadata, got _type %q", t)
	}
	signed := canonical.CopyDoc(currentSigned)

	version, err := canonical.Int(signed, "version")
	if err != nil {
		return nil, fmt.Errorf("current root: %w", err)
	}
	signed["version"] = version + 1

	expires, err := nextExpiry(signed, now, expirationDays)
	if err != nil {
		return nil, err
	}
	signed["expires"] = expires

	return canonical.Doc{"signatures": []any{}, "signed": signed}, nil
}

// Expiry counts from now, never from the previous expiry. The Python scripts
// add the interval to the old value, which keeps an already-expired role expired
// and, on repeated rotations, pushes the lifetime out further every time.
func nextExpiry(signed canonical.Doc, now time.Time, days int) (string, error) {
	if now.IsZero() {
		now = time.Now()
	}

	// Read the current value only to reject metadata we cannot understand.
	current, err := canonical.String(signed, "expires")
	if err != nil {
		return "", err
	}
	if _, err := ParseExpiry(current); err != nil {
		return "", err
	}

	return now.UTC().AddDate(0, 0, days).Format(timeFormat), nil
}

// Keeping an expiry only makes sense while it is still ahead: carried over from
// expired metadata it would publish a root that is dead on arrival.
func checkStillValid(signed canonical.Doc, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	current, err := canonical.String(signed, "expires")
	if err != nil {
		return err
	}
	t, err := ParseExpiry(current)
	if err != nil {
		return err
	}
	if !t.After(now) {
		return fmt.Errorf("root expired at %s, it cannot be kept: set a new expiry", current)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func keyIDsOfOtherRoles(roles canonical.Doc, skip []string) map[string]bool {
	used := map[string]bool{}
	for name, v := range roles {
		if contains(skip, name) {
			continue
		}
		role, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for _, id := range stringList(role["keyids"]) {
			used[id] = true
		}
	}
	return used
}

func stringList(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func dropOrphanKeys(keyStore, roles canonical.Doc) {
	used := map[string]bool{}
	for _, v := range roles {
		role, ok := v.(map[string]any)
		if !ok {
			continue
		}
		for _, id := range stringList(role["keyids"]) {
			used[id] = true
		}
	}
	for id := range keyStore {
		if !used[id] {
			delete(keyStore, id)
		}
	}
}
