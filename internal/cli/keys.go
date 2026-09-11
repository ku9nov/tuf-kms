package cli

import (
	"fmt"
	"text/tabwriter"

	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/spf13/cobra"
)

func keysCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "keys", Short: "Inspect the local keystore"}
	cmd.AddCommand(keysListCmd())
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
				if file == "" {
					file = "- (no private key)"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", role, id, e.Status, file)
			}
			if err := w.Flush(); err != nil {
				return err
			}

			if len(store.Thresholds) > 0 {
				fmt.Fprintln(cmd.OutOrStdout())
				fmt.Fprintln(cmd.OutOrStdout(), "Thresholds:")
				for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
					if t, ok := store.Thresholds[role]; ok {
						fmt.Fprintf(cmd.OutOrStdout(), "  %-10s %d\n", role, t)
					}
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
