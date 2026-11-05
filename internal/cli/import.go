package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/spf13/cobra"
)

func importCmd() *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "import <key_info_*.json>",
		Short: "Import keys from the Python scripts' key_info file",
		Long: "Reads a key_info_<app>_<admin>.json (or a partial new_*_keys_info_*.json)\n" +
			"written by the dashboard's Python scripts, copies the private keys into the\n" +
			"tuf-kms layout and writes keystore.json.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runImport(cmd, args[0], force)
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "overwrite an existing keystore")
	return cmd
}

func runImport(cmd *cobra.Command, path string, force bool) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}
	if cfg.IsRSTUF() {
		return fmt.Errorf("import reads the faynoSync dashboard's Python key files and only applies to server %s", config.ServerFaynoSync)
	}
	if err := cfg.MakeDirs(); err != nil {
		return err
	}

	storePath := filepath.Join(cfg.Dir, keystore.FileName)
	if _, err := os.Stat(storePath); err == nil && !force {
		return fmt.Errorf("%s already exists, use --force to replace it", storePath)
	}

	legacy, err := keystore.ParseLegacy(path)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if legacy.Algorithm != "" && legacy.Algorithm != cfg.KeyType {
		fmt.Fprintf(out, "note: %s was generated with %s, config says %s; imported keys keep their own type\n",
			filepath.Base(path), legacy.Algorithm, cfg.KeyType)
	}

	var pass []byte
	if needsPassphrase(legacy) {
		pass, err = rootPassphrase("Passphrase to encrypt the imported root keys", true)
		if err != nil {
			return err
		}
	}

	return importKeys(cfg, legacy, pass, out)
}

func importKeys(cfg *config.Config, legacy *keystore.LegacyImport, pass []byte, out io.Writer) error {
	storePath := filepath.Join(cfg.Dir, keystore.FileName)

	store := keystore.New(cfg.Dir)
	store.Thresholds = legacy.Thresholds

	var imported, missing int
	for _, lk := range legacy.Keys {
		entry := keystore.Entry{
			KeyID:         lk.KeyID,
			Role:          lk.Role,
			DelegatedRole: lk.DelegatedRole,
			KeyType:       lk.KeyType,
			Scheme:        lk.Scheme,
			Public:        lk.Public,
			Status:        keystore.StatusActive,
		}

		if lk.Path == "" || !fileExists(lk.Path) {
			// Common when root keys live on another machine: keep the public
			// half so rotations can still reason about the role.
			fmt.Fprintf(out, "warning: private key for %s (%s) not found, importing public data only\n",
				short(lk.KeyID), lk.Role)
			missing++
			store.Add(entry)
			continue
		}

		// Python-generated keys are unencrypted, but a key file already in the
		// tuf-kms layout is not; keys.Load ignores the passphrase for plain PEM.
		loadPass := []byte(nil)
		if lk.Role == keystore.RoleRoot {
			loadPass = pass
		}
		key, err := keys.Load(lk.Path, loadPass)
		if err != nil {
			return fmt.Errorf("%s: %w", lk.Role, err)
		}
		// The private key is the authority: it proves what the key ID really is.
		if key.ID != lk.KeyID {
			return fmt.Errorf("%s: key info says key ID is %s but %s holds %s",
				lk.Role, lk.KeyID, lk.Path, key.ID)
		}

		dst, rel, keyPass := cfg.OnlineKeysDir(), filepath.Join("keys", "online", key.ID), []byte(nil)
		if lk.Role == keystore.RoleRoot {
			dst, rel, keyPass = cfg.RootKeysDir(), filepath.Join("keys", "root", key.ID), pass
		}
		if err := key.Save(filepath.Join(dst, key.ID), keyPass); err != nil {
			return err
		}

		entry.KeyType = key.Type
		entry.Scheme = key.Scheme
		entry.Public = key.Public
		entry.File = rel
		store.Add(entry)
		imported++
	}

	if err := store.Save(); err != nil {
		return err
	}

	fmt.Fprintf(out, "\nImported %d key(s) with private material", imported)
	if missing > 0 {
		fmt.Fprintf(out, ", %d without", missing)
	}
	fmt.Fprintf(out, "\nWritten %s\n", storePath)
	if pass != nil {
		fmt.Fprintf(out, "Root keys re-saved encrypted in %s\n", cfg.RootKeysDir())
	}
	fmt.Fprintln(out, "\nRun 'tuf-kms keys list' to check the result.")
	return nil
}

func needsPassphrase(legacy *keystore.LegacyImport) bool {
	for _, k := range legacy.Keys {
		if k.Role == keystore.RoleRoot && k.Path != "" && fileExists(k.Path) {
			return true
		}
	}
	return false
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
