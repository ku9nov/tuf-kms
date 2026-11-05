package cli

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/spf13/cobra"
)

func renewCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "renew", Short: "Extend the lifetime of metadata without replacing keys"}
	cmd.AddCommand(renewRootCmd())
	return cmd
}

func renewRootCmd() *cobra.Command {
	var (
		expirationDays int
		trustDir       string
		assumeYes      bool
	)

	cmd := &cobra.Command{
		Use:   "root",
		Short: "Publish a new root version with a later expiry and the same keys",
		Long: "Root is the only role whose expiry is ours: the server never re-signs it,\n" +
			"and every other role's lifetime comes from the server's own settings.\n" +
			"Renewing publishes a new root version signed by the keys root already\n" +
			"has, so nothing is rotated and no online key moves.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRenewRoot(cmd, expirationDays, trustDir, assumeYes)
		},
	}

	fl := cmd.Flags()
	fl.IntVar(&expirationDays, "expires", 364, "root expiration in days, counted from now")
	fl.StringVar(&trustDir, "trust-dir", "", "use metadata from this directory instead of fetching")
	fl.BoolVar(&assumeYes, "yes", false, "do not ask for confirmation")
	return cmd
}

func runRenewRoot(cmd *cobra.Command, expirationDays int, trustDir string, assumeYes bool) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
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
	if err := metadata.CheckExpiration("root", expirationDays); err != nil {
		return err
	}
	if err := announceRootExpiry(out, snap, time.Now().UTC().AddDate(0, 0, expirationDays), assumeYes); err != nil {
		return err
	}

	rootShape, err := currentRoleShape(snap, keystore.RoleRoot)
	if err != nil {
		return err
	}
	rootSigners := store.Active(keystore.RoleRoot)
	if len(rootSigners) == 0 {
		return fmt.Errorf("no active root keys in the keystore: root metadata cannot be signed")
	}

	pass, err := rootPassphrase("Existing passphrase for the root keys", false)
	if err != nil {
		return err
	}
	signers, err := loadRootSigners(store, rootSigners, pass, rootShape.threshold)
	if err != nil {
		return err
	}

	next, err := metadata.RenewRoot(snap.Root, expirationDays, time.Time{})
	if err != nil {
		return err
	}
	version, err := canonical.Int(next["signed"].(canonical.Doc), "version")
	if err != nil {
		return err
	}

	// The key set does not change, so these signatures satisfy both the outgoing
	// and the incoming document; there is no second, "new" set to emit.
	signatures := map[string]canonical.Doc{}
	for i, k := range signers {
		sig, err := k.Sign(next["signed"])
		if err != nil {
			return err
		}
		signatures[fmt.Sprintf("root-%d.json", i+1)] = rootSignature(cfg, k.ID, sig)
	}

	if err := resetOutputs(cfg); err != nil {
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

	metadataPath := filepath.Join(cfg.OutDir(), "root-metadata.json")
	if err := canonical.WriteFile(metadataPath, rootSubmission(cfg, next)); err != nil {
		return err
	}

	fmt.Fprintf(out, "Renewing root: version %d -> %d, keys unchanged\n", version-1, version)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Written:")
	fmt.Fprintf(out, "  %s\n", metadataPath)
	for _, p := range written {
		fmt.Fprintf(out, "  %s\n", p)
	}
	fmt.Fprintln(out)
	if cfg.IsRSTUF() {
		printRSTUFRootSteps(out, cfg, metadataPath, written, "")
		fmt.Fprintln(out, "\nNo key changed, so 'fetch' has nothing to promote: it only confirms the new root is live.")
		return nil
	}
	fmt.Fprintln(out, "Next, in the dashboard:")
	fmt.Fprintf(out, "  1. TUF -> Renew root -> Submit metadata -> paste %s\n", metadataPath)
	step := 2
	for _, p := range written {
		fmt.Fprintf(out, "  %d. Submit signature -> paste %s\n", step, p)
		step++
	}
	fmt.Fprintf(out, "  %d. Run 'tuf-kms fetch' once the dashboard reports the update finished\n", step)
	fmt.Fprintln(out, "\nNo key changed, so 'fetch' has nothing to promote: it only confirms the new root is live.")
	return nil
}
