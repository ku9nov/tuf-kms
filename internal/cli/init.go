package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/spf13/cobra"
)

func initCmd() *cobra.Command {
	var c config.Config
	var force bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create tuf-kms.yaml and the working directories",
		RunE: func(cmd *cobra.Command, args []string) error {
			c.Dir = flagDir

			path := filepath.Join(c.Dir, config.FileName)
			if _, err := os.Stat(path); err == nil && !force {
				return fmt.Errorf("%s already exists, use --force to overwrite", path)
			}

			if len(c.DelegationPaths) == 0 {
				c.DelegationPaths = config.DefaultDelegationPaths(c.App, c.Admin)
			}
			if err := c.Validate(); err != nil {
				return err
			}
			if err := c.MakeDirs(); err != nil {
				return err
			}
			if err := c.Save(); err != nil {
				return err
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Written %s\n", path)
			fmt.Fprintf(out, "  app         %s\n", c.App)
			fmt.Fprintf(out, "  admin       %s\n", c.Admin)
			fmt.Fprintf(out, "  key type    %s\n", c.KeyType)
			fmt.Fprintf(out, "Directories: keys/root keys/online trust out\n")
			return nil
		},
	}

	f := cmd.Flags()
	f.StringVar(&c.App, "app", "", "application name in faynoSync (required)")
	f.StringVar(&c.Admin, "admin", "", "owner/username in faynoSync (required)")
	f.StringVar(&c.KeyType, "key-type", "ed25519", "ed25519, rsa or ecdsa")
	f.StringVar(&c.MetadataURL, "metadata-url", "", "public S3 base URL, e.g. https://cdn.example.com/tuf_metadata")
	f.StringSliceVar(&c.DelegationPaths, "delegation-path", nil, "override default delegation paths (repeatable)")
	f.BoolVar(&force, "force", false, "overwrite an existing config")
	cmd.MarkFlagRequired("app")
	cmd.MarkFlagRequired("admin")

	return cmd
}
