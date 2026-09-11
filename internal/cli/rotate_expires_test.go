package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/trust"
	"github.com/spf13/cobra"
)

func snapshotWithRootExpiry(expires string) *trust.Snapshot {
	return &trust.Snapshot{
		Root: canonical.Doc{"signed": canonical.Doc{"_type": "root", "version": 4, "expires": expires}},
	}
}

func boundCmd(t *testing.T, args ...string) (*cobra.Command, *rotateFlags) {
	t.Helper()
	var f rotateFlags
	cmd := &cobra.Command{Use: "role", RunE: func(*cobra.Command, []string) error { return nil }}
	f.bind(cmd)
	if err := cmd.Flags().Parse(args); err != nil {
		t.Fatal(err)
	}
	return cmd, &f
}

// The whole reason the flag was renamed: on 'rotate role' it silently rewrote
// root's lifetime, and the role's own expiry is not ours to set.
func TestExpiresIsRefusedWhenRotatingAnOnlineRole(t *testing.T) {
	cmd, f := boundCmd(t, "--expires", "1")

	_, err := f.resolveRootExpires(cmd, "timestamp", snapshotWithRootExpiry("2027-09-10T09:55:23Z"))
	if err == nil {
		t.Fatal("--expires on 'rotate role' was accepted")
	}
	for _, want := range []string{"would change ROOT", "TIMESTAMP_EXPIRATION", "--root-expires"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error does not mention %q: %v", want, err)
		}
	}
}

func TestExpiresStillWorksWhenRotatingRoot(t *testing.T) {
	cmd, f := boundCmd(t, "--expires", "200")

	days, err := f.resolveRootExpires(cmd, "root", snapshotWithRootExpiry("2027-09-10T09:55:23Z"))
	if err != nil {
		t.Fatal(err)
	}
	if days != 200 {
		t.Fatalf("got %d days, want 200", days)
	}
}

// Without a flag the rotation must leave root's lifetime where it is, instead
// of resetting it to a hardcoded default nobody asked for.
func TestRootExpiryIsPreservedByDefault(t *testing.T) {
	cmd, f := boundCmd(t)
	expires := time.Now().UTC().AddDate(0, 0, 120).Format("2006-01-02T15:04:05Z")

	days, err := f.resolveRootExpires(cmd, "snapshot", snapshotWithRootExpiry(expires))
	if err != nil {
		t.Fatal(err)
	}
	if days != 120 {
		t.Fatalf("got %d days, want the 120 root already has", days)
	}
}

func TestRootExpiresFlagWins(t *testing.T) {
	cmd, f := boundCmd(t, "--root-expires", "30")

	days, err := f.resolveRootExpires(cmd, "snapshot", snapshotWithRootExpiry("2027-09-10T09:55:23Z"))
	if err != nil {
		t.Fatal(err)
	}
	if days != 30 {
		t.Fatalf("got %d days, want 30", days)
	}
}

func TestShorteningRootExpiryNeedsConfirmation(t *testing.T) {
	snap := snapshotWithRootExpiry(time.Now().UTC().AddDate(0, 0, 300).Format("2006-01-02T15:04:05Z"))
	var out bytes.Buffer

	// --yes stands in for the answer; without a terminal the prompt must not hang.
	if err := announceRootExpiry(&out, snap, 30, true); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Root expires") {
		t.Fatalf("the change was not announced: %q", out.String())
	}

	out.Reset()
	if err := announceRootExpiry(&out, snap, 30, false); err == nil {
		t.Fatal("shortening root's lifetime went through unconfirmed")
	}

	out.Reset()
	if err := announceRootExpiry(&out, snap, 364, false); err != nil {
		t.Fatalf("extending root's lifetime must not ask: %v", err)
	}
}
