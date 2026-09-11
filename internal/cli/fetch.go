package cli

import (
	"fmt"

	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/trust"
	"github.com/spf13/cobra"
)

func fetchCmd() *cobra.Command {
	var trustDir string

	cmd := &cobra.Command{
		Use:   "fetch",
		Short: "Refresh the trusted view of the repository metadata",
		Long: "Runs a full TUF refresh against the public metadata URL and stores the\n" +
			"verified result in trust/. With --trust-dir it verifies an existing copy\n" +
			"instead, for machines with no network access.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFetch(cmd, trustDir)
		},
	}

	cmd.Flags().StringVar(&trustDir, "trust-dir", "", "verify metadata already present in this directory instead of downloading")
	return cmd
}

func runFetch(cmd *cobra.Command, trustDir string) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}

	var snap *trust.Snapshot
	if trustDir != "" {
		snap, err = trust.LoadOffline(trustDir)
	} else {
		if err := cfg.MakeDirs(); err != nil {
			return err
		}
		var metadataURL string
		metadataURL, err = trust.MetadataURL(cfg.MetadataURL, cfg.Admin, cfg.App)
		if err != nil {
			return err
		}
		snap, err = trust.Fetch(cfg.TrustDir(), metadataURL)
	}
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintln(out, "Verified metadata:")
	for _, role := range append([]string{"root", "timestamp", "snapshot", "targets"}, snap.DelegatedNames()...) {
		version, err := snap.Version(role)
		if err != nil {
			return err
		}
		expires, err := snap.Expires(role)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "  %-12s version %-4d expires %s\n", role, version, expires)
	}

	promoted, err := promoteFromSnapshot(cfg, snap, out)
	if err != nil {
		return err
	}
	if promoted == 0 {
		fmt.Fprintln(out, "\nKeystore already matches the repository.")
	}
	return nil
}

func roleLabel(e keystore.Entry) string {
	if e.DelegatedRole != "" {
		return e.Role + "/" + e.DelegatedRole
	}
	return e.Role
}

// Pending keys become active only once the repository actually serves them, so
// a submission that never landed cannot leave the keystore out of sync.
func promoteFromSnapshot(cfg *config.Config, snap *trust.Snapshot, out interface{ Write([]byte) (int, error) }) (int, error) {
	store, err := keystore.Load(cfg.Dir)
	if err != nil {
		// No keystore yet is fine: fetch is useful on its own.
		fmt.Fprintf(out, "\nNo keystore found, nothing to promote.\n")
		return 0, nil
	}

	live := snap.KeyIDs()
	var pending []string
	for _, id := range live {
		if e, ok := store.ByID(id); ok && e.Status == keystore.StatusPending {
			pending = append(pending, id)
		}
	}
	if len(pending) == 0 {
		return 0, nil
	}

	store.Promote(live)
	if err := store.Save(); err != nil {
		return 0, err
	}

	fmt.Fprintf(out, "\nPromoted %d key(s) now live in the repository:\n", len(pending))
	for _, id := range pending {
		e, _ := store.ByID(id)
		fmt.Fprintf(out, "  %s %s -> active\n", roleLabel(e), short(id))
	}
	for _, e := range store.Keys {
		if e.Status == keystore.StatusRetired {
			fmt.Fprintf(out, "  %s %s -> retired\n", roleLabel(e), short(e.KeyID))
		}
	}
	return len(pending), nil
}
