package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ku9nov/tuf-kms/internal/canonical"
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
		metadataURL, err = repoMetadataURL(cfg)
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

	return reconcile(cfg, snap, out)
}

func roleLabel(e keystore.Entry) string {
	if e.DelegatedRole != "" {
		return e.Role + "/" + e.DelegatedRole
	}
	return e.Role
}

func reconcile(cfg *config.Config, snap *trust.Snapshot, out io.Writer) error {
	store, err := keystore.Load(cfg.Dir)
	if err != nil {
		// No keystore is fine: fetch is useful on its own. Anything else is not.
		if errors.Is(err, fs.ErrNotExist) || strings.Contains(err.Error(), "not found in") {
			fmt.Fprintln(out, "\nNo keystore found, nothing to reconcile.")
			return nil
		}
		return err
	}
	if err := checkStoreServer(cfg, store); err != nil {
		return err
	}

	before := map[string]string{}
	for _, e := range store.Keys {
		before[e.KeyID] = e.Status
	}

	live := snap.KeyIDs()
	store.Promote(live)
	thresholdDrift := store.SyncThresholds(snap.Thresholds())

	var promoted, retired []keystore.Entry
	for _, e := range store.Keys {
		switch {
		case before[e.KeyID] == keystore.StatusPending && e.Status == keystore.StatusActive:
			promoted = append(promoted, e)
		case before[e.KeyID] == keystore.StatusActive && e.Status == keystore.StatusRetired:
			retired = append(retired, e)
		}
	}

	known := map[string]bool{}
	for _, e := range store.Keys {
		known[e.KeyID] = true
	}
	var unknown []string
	for _, id := range live {
		if !known[id] {
			unknown = append(unknown, id)
		}
	}
	var missing []keystore.Entry
	liveSet := map[string]bool{}
	for _, id := range live {
		liveSet[id] = true
	}
	for _, e := range store.Keys {
		if e.Status == keystore.StatusActive && !liveSet[e.KeyID] {
			missing = append(missing, e)
		}
	}

	if err := store.Save(); err != nil {
		return err
	}

	quiet := true
	if len(promoted) > 0 {
		quiet = false
		fmt.Fprintf(out, "\nPromoted %d key(s) now live in the repository:\n", len(promoted))
		for _, e := range promoted {
			fmt.Fprintf(out, "  %s %s -> active\n", roleLabel(e), short(e.KeyID))
		}
	}
	if len(retired) > 0 {
		quiet = false
		fmt.Fprintf(out, "\nRetired %d key(s) the repository no longer trusts:\n", len(retired))
		for _, e := range retired {
			fmt.Fprintf(out, "  %s %s -> retired\n", roleLabel(e), short(e.KeyID))
		}
		printServerCleanup(out, retired, cfg.ServerLabel())
	}
	if len(thresholdDrift) > 0 {
		quiet = false
		fmt.Fprintln(out, "\nThresholds taken from the repository:")
		for _, group := range sortedGroups(thresholdDrift) {
			d := thresholdDrift[group]
			switch {
			case d[0] == 0:
				fmt.Fprintf(out, "  %-22s %d\n", group, d[1])
			case d[1] == 0:
				// An older bootstrap recorded a delegated role under its bare
				// name; the role is still there, only the key it is filed under
				// changed.
				if moved, ok := store.Thresholds[keystore.RoleDelegated+":"+group]; ok {
					fmt.Fprintf(out, "  %-22s %d -> now recorded as %s:%s (%d)\n",
						group, d[0], keystore.RoleDelegated, group, moved)
					continue
				}
				fmt.Fprintf(out, "  %-22s %d -> gone from the repository\n", group, d[0])
			default:
				fmt.Fprintf(out, "  %-22s %d -> %d\n", group, d[0], d[1])
			}
		}
	}
	if len(unknown) > 0 {
		quiet = false
		fmt.Fprintf(out, "\n%d key(s) the repository trusts are not in this keystore:\n", len(unknown))
		for _, id := range unknown {
			fmt.Fprintf(out, "  %s\n", short(id))
		}
		fmt.Fprintln(out, "  Someone rotated from another machine, or this keystore is a copy left behind.")
	}
	if len(missing) > 0 {
		quiet = false
		fmt.Fprintf(out, "\n%d active key(s) are not trusted by the repository:\n", len(missing))
		for _, e := range missing {
			fmt.Fprintf(out, "  %s %s\n", roleLabel(e), short(e.KeyID))
		}
	}

	if len(promoted) > 0 || submittedRootIsLive(cfg, snap) {
		clearSpentOutputs(cfg, out)
	}
	if quiet {
		fmt.Fprintln(out, "\nKeystore matches the repository: same keys, same thresholds.")
	}
	return nil
}

// The rotation told the operator to copy the new keys in; nothing ever told
// them the replaced ones are still sitting there.
func printServerCleanup(out io.Writer, retired []keystore.Entry, server string) {
	var online, kms []keystore.Entry
	for _, e := range retired {
		switch {
		case e.Role == keystore.RoleRoot:
		case e.URI != "":
			kms = append(kms, e)
		default:
			online = append(online, e)
		}
	}

	if len(online) > 0 {
		fmt.Fprintln(out, "\n!! Delete these from ONLINE_KEY_DIR on the "+server+",")
		fmt.Fprintln(out, "!! the repository no longer trusts them:")
		for _, e := range online {
			fmt.Fprintf(out, "  %s\n", e.KeyID)
		}
	}
	// A retired KMS key still signs for anyone allowed to use it.
	if len(kms) > 0 {
		fmt.Fprintln(out, "\n!! Disable these keys in their KMS (or schedule deletion),")
		fmt.Fprintln(out, "!! the repository no longer trusts them:")
		for _, e := range kms {
			fmt.Fprintf(out, "  %s\n", e.URI)
		}
	}
}

// A renewal or a bootstrap changes no key, so nothing gets promoted; the root
// it carried being served is the only sign that out/ is spent.
func submittedRootIsLive(cfg *config.Config, snap *trust.Snapshot) bool {
	live, err := snap.Version("root")
	if err != nil {
		return false
	}
	for _, name := range []string{"root-metadata.json", "bootstrap-payload.json"} {
		doc, err := canonical.DecodeFile(filepath.Join(cfg.OutDir(), name))
		if err != nil {
			continue
		}
		root := doc
		if meta, err := canonical.Object(doc, "metadata"); err == nil {
			if inner, err := canonical.Object(meta, "root"); err == nil {
				root = inner
			}
		}
		signed, err := canonical.Object(root, "signed")
		if err != nil {
			continue
		}
		if version, err := canonical.Int(signed, "version"); err == nil && version <= live {
			return true
		}
	}
	return false
}

// Once the repository serves the new keys the submission is done, so what is
// left in out/ is spent: stale metadata 'verify' would pick up, and private
// online keys with no reason to stay on disk.
func clearSpentOutputs(cfg *config.Config, out io.Writer) {
	if err := resetOutputs(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
		return
	}
	fmt.Fprintf(out, "\nCleared %s: the submission it held is live now.\n", cfg.OutDir())
}

func sortedGroups(m map[string][2]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
