package cli

import (
	"os"

	"github.com/sirupsen/logrus"
	"github.com/spf13/cobra"
)

var (
	flagDir   string
	flagDebug bool
)

func Execute() error {
	root := &cobra.Command{
		Use:           "tuf-kms",
		Short:         "TUF key and metadata management for faynoSync and RSTUF",
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			logrus.SetOutput(os.Stderr)
			if flagDebug {
				logrus.SetLevel(logrus.DebugLevel)
			}
		},
	}

	root.PersistentFlags().StringVar(&flagDir, "dir", ".", "working directory")
	root.PersistentFlags().BoolVar(&flagDebug, "debug", false, "verbose diagnostics on stderr")

	root.AddCommand(bootstrapCmd())
	root.AddCommand(fetchCmd())
	root.AddCommand(importCmd())
	root.AddCommand(initCmd())
	root.AddCommand(keysCmd())
	root.AddCommand(renewCmd())
	root.AddCommand(rotateCmd())
	root.AddCommand(verifyCmd())
	root.AddCommand(versionCmd())

	return root.Execute()
}
