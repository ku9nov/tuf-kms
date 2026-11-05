package cli

import (
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

// faynoSync rejects a delegated role's signature until targets is signed; the
// names used to sort "default" and "superRole" ahead of "targets".
func TestDelegatedRotationSignaturesPutTargetsFirst(t *testing.T) {
	for _, role := range []string{"default", "superRole", "a", "zeta", "targets-like"} {
		names := map[string]canonical.Doc{}
		for i := 1; i <= 2; i++ {
			names[delegatedSignatureName(role, i)] = nil
			names[delegatedSignatureName("targets", i)] = nil
		}
		order := sortedNames(names)
		for i, name := range order {
			isTargets := strings.HasPrefix(name, "1-targets-")
			if isTargets != (i < 2) {
				t.Fatalf("role %q: order %v does not put targets first", role, order)
			}
		}
	}
}
