package metadata

import (
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

func TestRenewRootMovesOnlyVersionAndExpiry(t *testing.T) {
	current, _ := currentRoot(t)
	before, err := canonical.Encode(signedOf(t, current))
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 9, 11, 12, 0, 0, 0, time.UTC)
	next, err := RenewRoot(current, 364, now)
	if err != nil {
		t.Fatal(err)
	}

	signed := signedOf(t, next)
	version, err := canonical.Int(signed, "version")
	if err != nil {
		t.Fatal(err)
	}
	if version != 4 {
		t.Fatalf("version is %d, want 4", version)
	}
	if got, _ := canonical.String(signed, "expires"); got != "2027-09-10T12:00:00Z" {
		t.Fatalf("expires is %q, want 2027-09-10T12:00:00Z", got)
	}

	// Everything the roles and keys are made of must survive untouched: the
	// signatures of the current keys have to satisfy the new document too.
	for _, field := range []string{"keys", "roles", "consistent_snapshot", "spec_version", "_type"} {
		got, err := canonical.Encode(signed[field])
		if err != nil {
			t.Fatal(err)
		}
		want, err := canonical.Encode(signedOf(t, current)[field])
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("%s changed: %s != %s", field, got, want)
		}
	}

	after, err := canonical.Encode(signedOf(t, current))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Fatal("RenewRoot mutated the document it was given")
	}
}

func TestRenewRootRejectsBadInput(t *testing.T) {
	current, _ := currentRoot(t)

	if _, err := RenewRoot(current, 400, time.Time{}); err == nil {
		t.Fatal("expected an error for an expiry past the server limit")
	}
	if _, err := RenewRoot(current, 0, time.Time{}); err == nil {
		t.Fatal("expected an error for a zero expiry")
	}

	targets := canonical.Doc{"signed": canonical.Doc{"_type": "targets", "version": 1, "expires": "2027-01-01T00:00:00Z"}}
	if _, err := RenewRoot(targets, 30, time.Time{}); err == nil {
		t.Fatal("expected an error for non-root metadata")
	}
}
