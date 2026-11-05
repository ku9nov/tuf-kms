package cli

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/ku9nov/tuf-kms/internal/trust"
	"github.com/spf13/cobra"
)

func rotateDelegatedCmd() *cobra.Command {
	var (
		keyCount  int
		threshold int
		trustDir  string
		assumeYes bool
	)

	cmd := &cobra.Command{
		Use:   "delegated <role>",
		Short: "Rotate the keys of one delegated role",
		Long: "The expiry of targets and of the delegated role is kept at the lifetime\n" +
			"each has now. There is no flag for it: the server rewrites both from its\n" +
			"own settings at the next re-sign, so any value chosen here would only\n" +
			"survive until the next artifact is published.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRotateDelegated(cmd, args[0], keyCount, threshold, trustDir, assumeYes)
		},
	}

	fl := cmd.Flags()
	fl.IntVar(&keyCount, "keys", 0, "number of new keys (default: as many as the role has now)")
	fl.IntVar(&threshold, "threshold", 0, "new threshold (default: the role's current threshold)")
	fl.StringVar(&trustDir, "trust-dir", "", "use metadata from this directory instead of fetching")
	fl.BoolVar(&assumeYes, "yes", false, "do not ask for confirmation")
	return cmd
}

func runRotateDelegated(cmd *cobra.Command, role string, keyCount, threshold int, trustDir string, assumeYes bool) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}
	if cfg.IsRSTUF() {
		return fmt.Errorf("RSTUF signs its hash bins with the online key, they have no keys of their own: use 'tuf-kms rotate online'")
	}
	store, err := loadStore(cfg)
	if err != nil {
		return err
	}
	snap, err := currentMetadata(cfg, trustDir)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()

	delegated, ok := snap.Delegated[role]
	if !ok {
		return fmt.Errorf("delegated role %q not found in the repository (known: %v)", role, snap.DelegatedNames())
	}
	shape, err := delegatedShape(snap.Targets, role)
	if err != nil {
		return err
	}
	if keyCount == 0 {
		keyCount = shape.keyCount
	}
	if threshold == 0 {
		threshold = shape.threshold
	}
	if err := metadata.CheckThreshold(role, threshold, keyCount); err != nil {
		return err
	}
	if err := announceThreshold(out, role, shape.threshold, threshold, keyCount, assumeYes); err != nil {
		return err
	}

	targetsExpires, err := remainingDaysOf(snap, "targets")
	if err != nil {
		return err
	}
	delegatedExpires, err := remainingDaysOf(snap, role)
	if err != nil {
		return err
	}

	if err := metadata.CheckExpiration("targets", targetsExpires); err != nil {
		return err
	}
	if err := metadata.CheckExpiration("delegated", delegatedExpires); err != nil {
		return err
	}

	targetsSigners := store.Active(keystore.RoleTargets)
	targetsShape, err := currentRoleShape(snap, keystore.RoleTargets)
	if err != nil {
		return err
	}
	if len(targetsSigners) < targetsShape.threshold {
		return fmt.Errorf("targets threshold is %d but only %d targets key(s) are in the keystore", targetsShape.threshold, len(targetsSigners))
	}

	// Load the targets signers first: a missing or unreadable key must stop the
	// run before any new key file is written.
	targetsKeys := make([]*keys.Key, 0, targetsShape.threshold)
	for _, e := range targetsSigners[:targetsShape.threshold] {
		if e.File == "" {
			return fmt.Errorf("no private key for targets %s", short(e.KeyID))
		}
		k, err := keys.Load(store.KeyPath(e), nil)
		if err != nil {
			return err
		}
		targetsKeys = append(targetsKeys, k)
	}

	for _, e := range store.DropPending(keystore.RoleDelegated, role) {
		fmt.Fprintf(out, "Discarding key %s from an earlier, unfinished rotation\n", short(e.KeyID))
		if e.File != "" {
			removeQuietly(store.KeyPath(e))
		}
	}

	newKeys, err := generateRotationKeys(cfg, store, keystore.RoleDelegated, role, keyCount, nil)
	if err != nil {
		return err
	}

	newTargets, err := metadata.BuildTargets(snap.Targets, metadata.DelegatedChange{
		Role:           role,
		NewKeys:        publicKeys(newKeys),
		Threshold:      threshold,
		ExpirationDays: targetsExpires,
	})
	if err != nil {
		return err
	}
	newDelegated, err := metadata.BuildDelegated(delegated, delegatedExpires, time.Time{})
	if err != nil {
		return err
	}

	// Everything is built and signed in memory before out/ is touched.
	request := metadata.BuildRotationRequest(role, newTargets, newDelegated)

	signatures := map[string]canonical.Doc{}
	for i, k := range targetsKeys {
		doc, err := apiSignature("targets", k, newTargets["signed"])
		if err != nil {
			return err
		}
		signatures[delegatedSignatureName("targets", i+1)] = doc
	}
	for i, k := range newKeys[:threshold] {
		doc, err := apiSignature(role, k, newDelegated["signed"])
		if err != nil {
			return err
		}
		signatures[delegatedSignatureName(role, i+1)] = doc
	}

	if err := resetOutputs(cfg); err != nil {
		return err
	}
	requestPath := filepath.Join(cfg.OutDir(), "delegated-rotation-request.json")
	if err := canonical.WriteFile(requestPath, request); err != nil {
		return err
	}
	sigDir := filepath.Join(cfg.OutDir(), "signatures")
	if err := resetDir(sigDir); err != nil {
		return err
	}

	written := make([]string, 0, len(signatures))
	for _, name := range sortedNames(signatures) {
		path := filepath.Join(sigDir, name)
		if err := canonical.WriteFile(path, signatures[name]); err != nil {
			return err
		}
		written = append(written, path)
	}

	onlineDir, err := exportRotatedOnlineKeys(cfg, newKeys)
	if err != nil {
		return err
	}
	if err := store.Save(); err != nil {
		return err
	}

	targetsVersion, _ := canonical.Int(newTargets["signed"].(canonical.Doc), "version")
	delegatedVersion, _ := canonical.Int(newDelegated["signed"].(canonical.Doc), "version")

	fmt.Fprintf(out, "targets version %d -> %d (expires in %d days)\n", targetsVersion-1, targetsVersion, targetsExpires)
	fmt.Fprintf(out, "%s version %d -> %d (expires in %d days)\n", role, delegatedVersion-1, delegatedVersion, delegatedExpires)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Written:")
	fmt.Fprintf(out, "  %s\n", requestPath)
	for _, p := range written {
		fmt.Fprintf(out, "  %s\n", p)
	}
	fmt.Fprintf(out, "  %s\n", onlineDir)
	printOnlineKeyWarning(out, onlineDir, cfg.ServerKeyDir(), cfg.ServerLabel())

	fmt.Fprintln(out, "Next, in the dashboard:")
	fmt.Fprintf(out, "  1. Copy %s/* into %s/ on the server\n", onlineDir, cfg.ServerKeyDir())
	fmt.Fprintf(out, "  2. TUF -> Rotate delegated keys -> Stage metadata -> paste %s\n", requestPath)
	for i, p := range written {
		fmt.Fprintf(out, "  %d. Submit sign payload -> paste %s\n", i+3, p)
	}
	fmt.Fprintf(out, "  %d. Run 'tuf-kms fetch' once the dashboard reports signing complete\n", len(written)+3)
	fmt.Fprintln(out, "\nThe new keys stay 'pending' until 'tuf-kms fetch' sees them live.")
	return nil
}

// The server authorizes the delegated role's new keys only once the targets
// metadata naming them is signed, so targets' signatures go first. Sorted by
// name, as the steps print them and as a glob over out/signatures lists them,
// "default" or "superRole" would otherwise come before "targets".
func delegatedSignatureName(role string, i int) string {
	if role == "targets" {
		return fmt.Sprintf("1-targets-%d.json", i)
	}
	return fmt.Sprintf("2-%s-%d.json", role, i)
}

// The delegated panel posts the payload as it is, so it carries the role itself.
func apiSignature(role string, k *keys.Key, signed any) (canonical.Doc, error) {
	sig, err := k.Sign(signed)
	if err != nil {
		return nil, err
	}
	return canonical.Doc{
		"role":      role,
		"signature": canonical.Doc{"keyid": k.ID, "sig": sig},
	}, nil
}

func delegatedShape(targets canonical.Doc, role string) (roleShape, error) {
	signed, err := canonical.Object(targets, "signed")
	if err != nil {
		return roleShape{}, fmt.Errorf("targets: %w", err)
	}
	delegations, err := canonical.Object(signed, "delegations")
	if err != nil {
		return roleShape{}, fmt.Errorf("targets: %w", err)
	}
	roles, ok := delegations["roles"].([]any)
	if !ok {
		return roleShape{}, fmt.Errorf("targets delegations.roles is not an array")
	}

	for _, r := range roles {
		entry, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := entry["name"].(string); name != role {
			continue
		}
		ids, _ := entry["keyids"].([]any)
		threshold, err := canonical.Int(entry, "threshold")
		if err != nil {
			return roleShape{}, fmt.Errorf("delegated role %s: %w", role, err)
		}
		return roleShape{keyCount: len(ids), threshold: int(threshold)}, nil
	}
	return roleShape{}, fmt.Errorf("delegated role %q is not listed in targets delegations", role)
}

// Both documents must carry an expiry, but the operator does not get to pick
// it: the server recomputes it from its own policy at the next re-sign.
func remainingDaysOf(snap *trust.Snapshot, role string) (int, error) {
	expires, err := snap.Expires(role)
	if err != nil {
		return 0, err
	}
	return metadata.RemainingDays(expires, time.Time{}), nil
}
