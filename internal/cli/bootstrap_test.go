package cli

import (
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/metadata"
)

// Flags are checked before any key is generated: a rejected run must not leave
// private key files lying around.
func TestBootstrapFlagsValidate(t *testing.T) {
	good := func() bootstrapFlags {
		return bootstrapFlags{
			rootExpiration: 364, targetsExpiration: 6, snapshotExpiration: 6, timestampExpiration: 1,
			rootThreshold: 2, targetsThreshold: 1, snapshotThreshold: 1, timestampThreshold: 1,
			delegationThreshold: 1, roleName: "default",
		}
	}

	base := good()
	if err := base.validate(3); err != nil {
		t.Fatalf("valid flags rejected: %v", err)
	}

	cases := map[string]func(*bootstrapFlags){
		"root threshold above key count": func(f *bootstrapFlags) { f.rootThreshold = 5 },
		"root expiry too long":           func(f *bootstrapFlags) { f.rootExpiration = metadata.MaxRootExpirationDays + 1 },
		"targets expiry too long":        func(f *bootstrapFlags) { f.targetsExpiration = metadata.MaxTargetsExpirationDays + 1 },
		"snapshot expiry too long":       func(f *bootstrapFlags) { f.snapshotExpiration = metadata.MaxSnapshotExpirationDays + 1 },
		"timestamp expiry too long":      func(f *bootstrapFlags) { f.timestampExpiration = metadata.MaxTimestampExpirationDays + 1 },
		"zero expiry":                    func(f *bootstrapFlags) { f.rootExpiration = 0 },
		"zero threshold":                 func(f *bootstrapFlags) { f.targetsThreshold = 0 },
		"empty delegated role name":      func(f *bootstrapFlags) { f.roleName = "" },
	}
	for name, apply := range cases {
		t.Run(name, func(t *testing.T) {
			f := good()
			apply(&f)
			if err := f.validate(3); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestShortKeyID(t *testing.T) {
	long := strings.Repeat("a", 64)
	if got := short(long); got != strings.Repeat("a", 16)+"..." {
		t.Fatalf("got %q", got)
	}
	if got := short("abc"); got != "abc" {
		t.Fatalf("short ids must be left alone, got %q", got)
	}
}
