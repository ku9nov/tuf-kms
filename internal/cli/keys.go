package cli

import (
	"fmt"
	"os"
	"sort"
	"text/tabwriter"

	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/spf13/cobra"
)

func keysCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Inspect the local keystore"}
	cmd.AddCommand(keysListCmd(), keysPruneCmd())
	return cmd
}

func keysListCmd() *cobra.Command {
	var full bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List keys in the keystore",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := keystore.Load(flagDir)
			if err != nil {
				return err
			}

			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			fmt.Fprintln(w, "ROLE\tKEY ID\tSTATUS\tFILE")
			for _, e := range store.Sorted() {
				role := e.Role
				if e.DelegatedRole != "" {
					role = e.Role + "/" + e.DelegatedRole
				}
				id := e.KeyID
				if !full {
					id = short(id)
				}
				file := e.File
				switch {
				case file == "" && e.URI != "":
					file = e.URI
				case file == "":
					file = "- (no private key)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", role, id, e.Status, file)
			}
			if err := w.Flush(); err != nil {
				return err
			}

			if len(store.Thresholds) > 0 {
				groups := make([]string, 0, len(store.Thresholds))
				for g := range store.Thresholds {
					groups = append(groups, g)
				}
				sort.Strings(groups)

				fmt.Fprintln(cmd.OutOrStdout())
				fmt.Fprintln(cmd.OutOrStdout(), "Thresholds (as of the last fetch):")
				for _, g := range groups {
					fmt.Fprintf(cmd.OutOrStdout(), "  %-22s %d\n", g, store.Thresholds[g])
				}
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&full, "full", false, "print full key IDs")
	return cmd
}

func short(keyID string) string {
	if len(keyID) <= 16 {
		return keyID
	}
	return keyID[:16] + "..."
}

func keysPruneCmd() *cobra.Command {
	var assumeYes bool

	cmd := &cobra.Command{
		Use:   "prune",
		Short: "Delete the private keys of retired keys",
		Long: "A key is retired once 'fetch' has seen the repository stop trusting it.\n" +
			"Its private key has no use left, but it is still the material an attacker\n" +
			"wants, and retired root keys are encrypted with the passphrase the live\n" +
			"ones use. The keystore entry stays either way: which key signed what, and\n" +
			"when, is the audit trail.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runKeysPrune(cmd, assumeYes)
		},
	}

	cmd.Flags().BoolVar(&assumeYes, "yes", false, "do not ask for confirmation")
	return cmd
}

func runKeysPrune(cmd *cobra.Command, assumeYes bool) error {
	store, err := keystore.Load(flagDir)
	if err != nil {
		return err
	}

	var stale []keystore.Entry
	for _, e := range store.Sorted() {
		if e.Status == keystore.StatusRetired && e.File != "" {
			stale = append(stale, e)
		}
	}

	out := cmd.OutOrStdout()
	if len(stale) == 0 {
		fmt.Fprintln(out, "No retired private keys on disk.")
		return nil
	}

	fmt.Fprintf(out, "Retired private keys to delete (%d):\n", len(stale))
	roots := 0
	for _, e := range stale {
		if e.Role == keystore.RoleRoot {
			roots++
		}
		fmt.Fprintf(out, "  %-22s %s  %s\n", roleLabel(e), short(e.KeyID), e.File)
	}

	question := "Delete these private keys? The keystore entries stay."
	if roots > 0 {
		question = fmt.Sprintf(
			"Delete these private keys, including %d retired ROOT key(s)? This cannot be undone. The keystore entries stay.", roots)
	}
	if err := confirm(question, assumeYes); err != nil {
		return err
	}

	deleted := 0
	for _, e := range stale {
		path, ok := store.Forget(e.KeyID)
		if !ok {
			continue
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", path, err)
		}
		deleted++
	}
	if err := store.Save(); err != nil {
		return err
	}

	fmt.Fprintf(out, "Deleted %d private key file(s); %d keystore entry/entries kept without one.\n", deleted, deleted)
	return nil
}
