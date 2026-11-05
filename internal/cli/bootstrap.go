package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/spf13/cobra"
)

type bootstrapFlags struct {
	rootExpiration      int
	targetsExpiration   int
	snapshotExpiration  int
	timestampExpiration int

	rootThreshold       int
	targetsThreshold    int
	snapshotThreshold   int
	timestampThreshold  int
	delegationThreshold int

	rootKeys int
	roleName string
	force    bool

	bins           int
	binsExpiration int

	onlineKeyURI    string
	onlinePublicKey string
}

func (f *bootstrapFlags) validate(rootKeyCount int) error {
	roles := []struct {
		name      string
		days      int
		threshold int
		keys      int
	}{
		{"root", f.rootExpiration, f.rootThreshold, rootKeyCount},
		{"targets", f.targetsExpiration, f.targetsThreshold, f.targetsThreshold},
		{"snapshot", f.snapshotExpiration, f.snapshotThreshold, f.snapshotThreshold},
		{"timestamp", f.timestampExpiration, f.timestampThreshold, f.timestampThreshold},
	}
	for _, r := range roles {
		if err := metadata.CheckExpiration(r.name, r.days); err != nil {
			return err
		}
		if err := metadata.CheckThreshold(r.name, r.threshold, r.keys); err != nil {
			return err
		}
	}
	if f.roleName == "" {
		return fmt.Errorf("delegated role name is empty")
	}
	return metadata.CheckThreshold(f.roleName, f.delegationThreshold, f.delegationThreshold)
}

func bootstrapCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "bootstrap", Short: "Create the initial set of keys and the bootstrap payload"}
	cmd.AddCommand(bootstrapGenerateCmd())
	return cmd
}

func bootstrapGenerateCmd() *cobra.Command {
	var f bootstrapFlags

	cmd := &cobra.Command{
		Use:   "generate",
		Short: "Generate keys and build the bootstrap payload",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runBootstrapGenerate(cmd, &f)
		},
	}

	fl := cmd.Flags()
	fl.IntVar(&f.rootExpiration, "root-expiration", 364, "root expiration in days")
	fl.IntVar(&f.targetsExpiration, "targets-expiration", 6, "targets expiration in days")
	fl.IntVar(&f.snapshotExpiration, "snapshot-expiration", 6, "snapshot expiration in days")
	fl.IntVar(&f.timestampExpiration, "timestamp-expiration", 1, "timestamp expiration in days")
	fl.IntVar(&f.rootThreshold, "root-threshold", 2, "root signature threshold")
	fl.IntVar(&f.targetsThreshold, "targets-threshold", 1, "targets signature threshold")
	fl.IntVar(&f.snapshotThreshold, "snapshot-threshold", 1, "snapshot signature threshold")
	fl.IntVar(&f.timestampThreshold, "timestamp-threshold", 1, "timestamp signature threshold")
	fl.IntVar(&f.delegationThreshold, "delegation-threshold", 1, "delegated role signature threshold")
	fl.IntVar(&f.rootKeys, "root-keys", 0, "number of root keys (default: the threshold, minimum 2)")
	fl.StringVar(&f.roleName, "role", "default", "name of the delegated role")
	fl.BoolVar(&f.force, "force", false, "overwrite an existing keystore")
	fl.IntVar(&f.bins, "bins", 256, "rstuf: number of hash bins, a power of two")
	fl.IntVar(&f.binsExpiration, "bins-expiration", 1, "rstuf: hash bin expiration in days")
	fl.StringVar(&f.onlineKeyURI, "online-key-uri", "", "rstuf: sign online roles with this KMS key instead of a generated file, e.g. awskms:<key id>")
	fl.StringVar(&f.onlinePublicKey, "online-public-key", "", "rstuf: PEM public key of --online-key-uri")

	return cmd
}

func runBootstrapGenerate(cmd *cobra.Command, f *bootstrapFlags) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}
	if err := cfg.MakeDirs(); err != nil {
		return err
	}

	storePath := filepath.Join(cfg.Dir, keystore.FileName)
	if _, err := os.Stat(storePath); err == nil && !f.force {
		return fmt.Errorf("%s already exists: bootstrap runs once per app, use --force only if you know what you are doing", storePath)
	}

	rootKeyCount := f.rootKeys
	if rootKeyCount == 0 {
		rootKeyCount = defaultRootKeys(f.rootThreshold)
	}

	if err := refuseForeignFlags(cmd, cfg); err != nil {
		return err
	}
	if cfg.IsRSTUF() {
		return runBootstrapGenerateRSTUF(cmd, cfg, f, rootKeyCount, storePath)
	}

	// Check everything before generating: a rejected run must not leave private
	// key files behind.
	if err := f.validate(rootKeyCount); err != nil {
		return err
	}

	pass, err := rootPassphrase("Passphrase for the new root keys", true)
	if err != nil {
		return err
	}

	store := keystore.New(cfg.Dir)
	store.Server = cfg.Server
	store.Thresholds = map[string]int{
		keystore.RoleRoot:                         f.rootThreshold,
		keystore.RoleTargets:                      f.targetsThreshold,
		keystore.RoleSnapshot:                     f.snapshotThreshold,
		keystore.RoleTimestamp:                    f.timestampThreshold,
		keystore.RoleDelegated + ":" + f.roleName: f.delegationThreshold,
	}

	gen := &generator{cfg: cfg, store: store, passphrase: pass}

	rootKeys, err := gen.make(keystore.RoleRoot, "", rootKeyCount)
	if err != nil {
		return err
	}
	timestampKeys, err := gen.make(keystore.RoleTimestamp, "", f.timestampThreshold)
	if err != nil {
		return err
	}
	snapshotKeys, err := gen.make(keystore.RoleSnapshot, "", f.snapshotThreshold)
	if err != nil {
		return err
	}
	targetsKeys, err := gen.make(keystore.RoleTargets, "", f.targetsThreshold)
	if err != nil {
		return err
	}
	delegationKeys, err := gen.make(keystore.RoleDelegated, f.roleName, f.delegationThreshold)
	if err != nil {
		return err
	}

	in := metadata.BootstrapInput{
		AppName:   cfg.App,
		Root:      metadata.Role{ExpirationDays: f.rootExpiration, Threshold: f.rootThreshold, Keys: publicKeys(rootKeys)},
		Timestamp: metadata.Role{ExpirationDays: f.timestampExpiration, Threshold: f.timestampThreshold, Keys: publicKeys(timestampKeys)},
		Snapshot:  metadata.Role{ExpirationDays: f.snapshotExpiration, Threshold: f.snapshotThreshold, Keys: publicKeys(snapshotKeys)},
		Targets:   metadata.Role{ExpirationDays: f.targetsExpiration, Threshold: f.targetsThreshold, Keys: publicKeys(targetsKeys)},
		Delegation: metadata.Delegation{
			Name:      f.roleName,
			Paths:     cfg.DelegationPaths,
			Threshold: f.delegationThreshold,
			Keys:      publicKeys(delegationKeys),
		},
	}

	root, err := metadata.BuildBootstrapRoot(in)
	if err != nil {
		return err
	}

	signed := root["signed"]
	signatures := make([]any, 0, f.rootThreshold)
	for _, k := range rootKeys[:f.rootThreshold] {
		sig, err := k.Sign(signed)
		if err != nil {
			return err
		}
		signatures = append(signatures, canonical.Doc{"keyid": k.ID, "sig": sig})
	}
	root["signatures"] = signatures

	payload, err := metadata.BuildBootstrapPayload(in, root)
	if err != nil {
		return err
	}

	payloadPath := filepath.Join(cfg.OutDir(), "bootstrap-payload.json")
	if err := canonical.WriteFile(payloadPath, payload); err != nil {
		return err
	}
	// Pinned root for later 'tuf-kms fetch'.
	if err := canonical.WriteFile(filepath.Join(cfg.TrustDir(), "root.json"), root); err != nil {
		return err
	}
	onlineDir, err := exportOnlineKeys(cfg, store)
	if err != nil {
		return err
	}
	if err := store.Save(); err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Generated keys: root %d (threshold %d), targets %d, snapshot %d, timestamp %d, %s %d\n",
		len(rootKeys), f.rootThreshold, len(targetsKeys), len(snapshotKeys), len(timestampKeys), f.roleName, len(delegationKeys))
	fmt.Fprintf(out, "Root metadata version 1, expires in %d days, signed by %d root key(s)\n", f.rootExpiration, f.rootThreshold)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Written:")
	fmt.Fprintf(out, "  %s\n", payloadPath)
	fmt.Fprintf(out, "  %s\n", filepath.Join(cfg.TrustDir(), "root.json"))
	fmt.Fprintf(out, "  %s\n", storePath)
	fmt.Fprintf(out, "  %s (root keys, encrypted)\n", cfg.RootKeysDir())
	fmt.Fprintf(out, "  %s\n", onlineDir)
	printOnlineKeyWarning(out, onlineDir, cfg.ServerKeyDir(), cfg.ServerLabel())
	fmt.Fprintln(out, "Next:")
	fmt.Fprintf(out, "  1. Copy %s/* into %s/ on the faynoSync server\n", onlineDir, cfg.ServerKeyDir())
	fmt.Fprintf(out, "  2. Dashboard -> TUF -> Bootstrap -> Custom payload -> paste %s\n", payloadPath)
	fmt.Fprintln(out, "  3. Keep keys/root and its passphrase offline; the server must never see them")

	return nil
}

type generator struct {
	cfg        *config.Config
	store      *keystore.Store
	passphrase []byte
}

func (g *generator) make(role, delegatedRole string, count int) ([]*keys.Key, error) {
	if count < 1 {
		return nil, fmt.Errorf("%s: need at least one key", role)
	}

	out := make([]*keys.Key, 0, count)
	for i := 0; i < count; i++ {
		k, err := keys.Generate(g.cfg.KeyType)
		if err != nil {
			return nil, err
		}

		dir, pass := g.cfg.OnlineKeysDir(), []byte(nil)
		rel := filepath.Join("keys", "online", k.ID)
		if role == keystore.RoleRoot {
			dir, pass = g.cfg.RootKeysDir(), g.passphrase
			rel = filepath.Join("keys", "root", k.ID)
		}
		if err := k.Save(filepath.Join(dir, k.ID), pass); err != nil {
			return nil, err
		}

		g.store.Add(keystore.Entry{
			KeyID:         k.ID,
			Role:          role,
			DelegatedRole: delegatedRole,
			KeyType:       k.Type,
			Scheme:        k.Scheme,
			Public:        k.Public,
			File:          rel,
			Status:        keystore.StatusActive,
		})
		out = append(out, k)
	}
	return out, nil
}

func publicKeys(ks []*keys.Key) []metadata.PublicKey {
	out := make([]metadata.PublicKey, 0, len(ks))
	for _, k := range ks {
		out = append(out, metadata.PublicKey{ID: k.ID, Type: k.Type, Scheme: k.Scheme, Public: k.Public})
	}
	return out
}

// Copies the keys the server needs into out/online-keys so the operator has one
// directory to move, instead of picking files out of the keystore by hand.
func exportOnlineKeys(cfg *config.Config, store *keystore.Store) (string, error) {
	dst := filepath.Join(cfg.OutDir(), "online-keys")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", dst, err)
	}

	for _, e := range store.Keys {
		// A KMS key has no file to hand over.
		if e.Role == keystore.RoleRoot || e.Status == keystore.StatusRetired || e.File == "" {
			continue
		}
		if err := copyFile(store.KeyPath(e), filepath.Join(dst, e.KeyID)); err != nil {
			return "", err
		}
	}
	return dst, nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open %s: %w", src, err)
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", dst, err)
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return fmt.Errorf("copy %s to %s: %w", src, dst, err)
	}
	return nil
}

func printOnlineKeyWarning(w io.Writer, dir, serverDir, server string) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "!! Copy "+dir+"/* into "+serverDir+"/ on the "+server)
	fmt.Fprintln(w, "!! BEFORE submitting metadata, otherwise the server cannot sign.")
	fmt.Fprintln(w)
}

// Flags of the other server's layout would be silently ignored, which reads as
// if they had taken effect.
func refuseForeignFlags(cmd *cobra.Command, cfg *config.Config) error {
	foreign := []string{"bins", "bins-expiration", "online-key-uri", "online-public-key"}
	if cfg.IsRSTUF() {
		foreign = []string{"targets-threshold", "snapshot-threshold", "timestamp-threshold", "delegation-threshold", "role"}
	}
	for _, name := range foreign {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s does not apply to server %s", name, cfg.Server)
		}
	}
	return nil
}

// RSTUF signs timestamp, snapshot, targets and every hash bin with one online
// key, which its worker finds through the x-rstuf-online-key-uri in root.
func runBootstrapGenerateRSTUF(cmd *cobra.Command, cfg *config.Config, f *bootstrapFlags, rootKeyCount int, storePath string) error {
	for _, r := range []struct {
		name string
		days int
	}{
		{"root", f.rootExpiration},
		{"targets", f.targetsExpiration},
		{"snapshot", f.snapshotExpiration},
		{"timestamp", f.timestampExpiration},
	} {
		if err := metadata.CheckExpiration(r.name, r.days); err != nil {
			return err
		}
	}
	if err := metadata.CheckThreshold("root", f.rootThreshold, rootKeyCount); err != nil {
		return err
	}
	// Checked before any key is generated, so a rejected run leaves no files.
	bins := metadata.BinsRole{Count: f.bins, ExpirationDays: f.binsExpiration}
	if err := bins.Validate(); err != nil {
		return err
	}
	external, err := loadExternalOnlineKey(cfg, f.onlineKeyURI, f.onlinePublicKey)
	if err != nil {
		return err
	}

	pass, err := rootPassphrase("Passphrase for the new root keys", true)
	if err != nil {
		return err
	}

	store := keystore.New(cfg.Dir)
	store.Server = cfg.Server
	store.Thresholds = map[string]int{
		keystore.RoleRoot:      f.rootThreshold,
		keystore.RoleTargets:   1,
		keystore.RoleSnapshot:  1,
		keystore.RoleTimestamp: 1,
	}
	gen := &generator{cfg: cfg, store: store, passphrase: pass}

	rootKeys, err := gen.make(keystore.RoleRoot, "", rootKeyCount)
	if err != nil {
		return err
	}
	var online []metadata.PublicKey
	if external != nil {
		store.Add(external.entry(keystore.StatusActive))
		online = []metadata.PublicKey{external.publicKey()}
	} else {
		onlineKeys, err := gen.make(keystore.RoleOnline, "", 1)
		if err != nil {
			return err
		}
		online = rstufOnlineKeys(onlineKeys)
	}

	in := metadata.BootstrapInput{
		Root:            metadata.Role{ExpirationDays: f.rootExpiration, Threshold: f.rootThreshold, Keys: publicKeys(rootKeys)},
		Timestamp:       metadata.Role{ExpirationDays: f.timestampExpiration, Threshold: 1, Keys: online},
		Snapshot:        metadata.Role{ExpirationDays: f.snapshotExpiration, Threshold: 1, Keys: online},
		Targets:         metadata.Role{ExpirationDays: f.targetsExpiration, Threshold: 1, Keys: online},
		SharedOnlineKey: true,
	}
	root, err := metadata.BuildBootstrapRoot(in)
	if err != nil {
		return err
	}
	signatures := make([]any, 0, f.rootThreshold)
	for _, k := range rootKeys[:f.rootThreshold] {
		sig, err := k.Sign(root["signed"])
		if err != nil {
			return err
		}
		signatures = append(signatures, canonical.Doc{"keyid": k.ID, "sig": sig})
	}
	root["signatures"] = signatures

	payload, err := metadata.BuildRSTUFBootstrapPayload(in, bins, root)
	if err != nil {
		return err
	}

	payloadPath := filepath.Join(cfg.OutDir(), "bootstrap-payload.json")
	if err := canonical.WriteFile(payloadPath, payload); err != nil {
		return err
	}
	if err := canonical.WriteFile(filepath.Join(cfg.TrustDir(), "root.json"), root); err != nil {
		return err
	}
	onlineDir, err := exportOnlineKeys(cfg, store)
	if err != nil {
		return err
	}
	if err := store.Save(); err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	if external != nil {
		fmt.Fprintf(out, "Generated keys: root %d (threshold %d); online key %s (timestamp, snapshot, targets, %d hash bins)\n",
			len(rootKeys), f.rootThreshold, external.uri, f.bins)
	} else {
		fmt.Fprintf(out, "Generated keys: root %d (threshold %d), online 1 (timestamp, snapshot, targets, %d hash bins)\n",
			len(rootKeys), f.rootThreshold, f.bins)
	}
	fmt.Fprintf(out, "Root metadata version 1, expires in %d days, signed by %d root key(s)\n", f.rootExpiration, f.rootThreshold)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Written:")
	fmt.Fprintf(out, "  %s\n", payloadPath)
	fmt.Fprintf(out, "  %s\n", filepath.Join(cfg.TrustDir(), "root.json"))
	fmt.Fprintf(out, "  %s\n", storePath)
	fmt.Fprintf(out, "  %s (root keys, encrypted)\n", cfg.RootKeysDir())
	if external != nil {
		printExternalKeyWarning(out, cfg, external.uri)
	} else {
		fmt.Fprintf(out, "  %s\n", onlineDir)
		printOnlineKeyWarning(out, onlineDir, cfg.ServerKeyDir(), cfg.ServerLabel())
	}
	fmt.Fprintln(out, "Next:")
	if external != nil {
		fmt.Fprintf(out, "  1. Make sure the %s can sign with %s\n", cfg.ServerLabel(), external.uri)
	} else {
		fmt.Fprintf(out, "  1. Copy %s/* into ONLINE_KEY_DIR on the %s, file names unchanged\n", onlineDir, cfg.ServerLabel())
	}
	fmt.Fprintf(out, "  2. %s\n", rstufPost(cfg, "api/v1/bootstrap/", payloadPath))
	fmt.Fprintf(out, "  3. Check the task with %s\n", rstufTaskHint(cfg))
	fmt.Fprintln(out, "     until it reports \"Bootstrap finished\"")
	fmt.Fprintln(out, "  4. Run 'tuf-kms fetch'")
	fmt.Fprintln(out, "  5. Keep keys/root and its passphrase offline; the server must never see them")
	return nil
}

// The worker resolves fn:<name> against ONLINE_KEY_DIR, and online keys are
// exported under their key ID.
func rstufOnlineKeys(ks []*keys.Key) []metadata.PublicKey {
	out := publicKeys(ks)
	for i := range out {
		out[i].OnlineKeyURI = "fn:" + out[i].ID
	}
	return out
}

// Matches what the dashboard's generator did before tuf-kms replaced it: as many
// root keys as the threshold, never fewer than two.
func defaultRootKeys(threshold int) int {
	if threshold < 2 {
		return 2
	}
	return threshold
}
