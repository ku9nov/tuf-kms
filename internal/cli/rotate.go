package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/ku9nov/tuf-kms/internal/trust"
	"github.com/spf13/cobra"
)

func rotateCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "rotate", Short: "Rotate keys and build the metadata to submit"}
	cmd.AddCommand(rotateRootCmd(), rotateRoleCmd(), rotateOnlineCmd(), rotateDelegatedCmd())
	return cmd
}

type rotateFlags struct {
	keyCount    int
	threshold   int
	rootExpires int
	// Accepted only by 'rotate root', where it always meant the same thing.
	// On 'rotate role' it silently rewrote root's lifetime, so it is refused.
	legacyExpires int
	trustDir      string
	assumeYes     bool

	// rotate online only
	onlineKeyURI    string
	onlinePublicKey string
}

func (f *rotateFlags) bind(cmd *cobra.Command) {
	fl := cmd.Flags()
	fl.IntVar(&f.keyCount, "keys", 0, "number of new keys (default: as many as the role has now)")
	fl.IntVar(&f.threshold, "threshold", 0, "new threshold (default: the role's current threshold)")
	fl.IntVar(&f.rootExpires, "root-expires", 0, "root expiration in days, counted from now (default: keep root's current expiry)")
	fl.IntVar(&f.legacyExpires, "expires", 0, "")
	_ = fl.MarkHidden("expires")
	fl.StringVar(&f.trustDir, "trust-dir", "", "use metadata from this directory instead of fetching")
	fl.BoolVar(&f.assumeYes, "yes", false, "do not ask for confirmation")
}

// Every rotation republishes root, so every rotation carries a root expiry.
// The flag can only ever mean root: an online role's own lifetime is server
// policy, rewritten from the server's settings at its next re-sign.
//
// keep means root's current expires is carried over verbatim; days is then only
// what remains of it, for display. Recomputing "now + remaining days" instead
// would round and move the expiry on every rotation.
func (f *rotateFlags) resolveRootExpires(cmd *cobra.Command, role string, snap *trust.Snapshot) (days int, keep bool, err error) {
	fl := cmd.Flags()

	if fl.Changed("expires") {
		if role != keystore.RoleRoot {
			return 0, false, fmt.Errorf("--expires here would change ROOT, not %s.\n"+
				"       %s's own lifetime is server policy (%s_EXPIRATION), change it in\n"+
				"       Dashboard -> TUF -> Config. Did you mean --root-expires?",
				role, role, strings.ToUpper(role))
		}
		if fl.Changed("root-expires") {
			return 0, false, fmt.Errorf("--expires and --root-expires are the same flag, pass only --root-expires")
		}
		fmt.Fprintln(os.Stderr, "note: --expires is now --root-expires")
		return f.legacyExpires, false, nil
	}
	if fl.Changed("root-expires") {
		return f.rootExpires, false, nil
	}

	expires, err := snap.Expires(keystore.RoleRoot)
	if err != nil {
		return 0, false, err
	}
	t, err := metadata.ParseExpiry(expires)
	if err != nil {
		return 0, false, err
	}
	if !t.After(time.Now()) {
		return 0, false, fmt.Errorf("root expired at %s, there is no expiry to keep: pass --root-expires", expires)
	}
	return metadata.RemainingDays(expires, time.Time{}), true, nil
}

// A lower threshold means fewer keys have to agree, which is the one parameter
// change that weakens the role while looking like any other number.
func announceThreshold(out io.Writer, role string, current, next, keyCount int, assumeYes bool) error {
	fmt.Fprintf(out, "Rotating %s: %d key(s), threshold %d", role, keyCount, next)
	if next != current {
		fmt.Fprintf(out, " (was %d)", current)
	}
	fmt.Fprintln(out)

	if next >= current {
		return nil
	}
	return confirm(fmt.Sprintf(
		"This lowers the %s threshold from %d to %d, so fewer keys have to agree. Continue?",
		role, current, next), assumeYes)
}

// Shortening root's lifetime is the one mistake this tool cannot walk back: the
// only way to undo it is another root signing ceremony.
func announceRootExpiry(out io.Writer, snap *trust.Snapshot, next time.Time, assumeYes bool) error {
	currentExpiry, err := currentRootExpiry(snap)
	if err != nil {
		return err
	}
	days := int(math.Ceil(time.Until(next).Hours() / 24))

	fmt.Fprintf(out, "Root expires %s -> %s (%d days)\n",
		currentExpiry.Format("2006-01-02"), next.Format("2006-01-02"), days)

	if !next.Before(currentExpiry) {
		return nil
	}
	return confirm(fmt.Sprintf(
		"This shortens root's lifetime by %d day(s); undoing it needs another root signing ceremony. Continue?",
		int(currentExpiry.Sub(next).Hours()/24)), assumeYes)
}

func currentRootExpiry(snap *trust.Snapshot) (time.Time, error) {
	current, err := snap.Expires(keystore.RoleRoot)
	if err != nil {
		return time.Time{}, err
	}
	return metadata.ParseExpiry(current)
}

// The moment root will expire at once the rotation is live.
func nextRootExpiry(snap *trust.Snapshot, days int, keep bool) (time.Time, error) {
	if keep {
		return currentRootExpiry(snap)
	}
	return time.Now().UTC().AddDate(0, 0, days), nil
}

func rotateRootCmd() *cobra.Command {
	var f rotateFlags

	cmd := &cobra.Command{
		Use:   "root",
		Short: "Rotate the root keys",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRotate(cmd, keystore.RoleRoot, &f)
		},
	}
	f.bind(cmd)
	return cmd
}

func rotateRoleCmd() *cobra.Command {
	var f rotateFlags

	cmd := &cobra.Command{
		Use:       "role <timestamp|snapshot|targets>",
		Short:     "Rotate the keys of one online role",
		Args:      cobra.ExactArgs(1),
		ValidArgs: []string{keystore.RoleTimestamp, keystore.RoleSnapshot, keystore.RoleTargets},
		RunE: func(cmd *cobra.Command, args []string) error {
			role := args[0]
			switch role {
			case keystore.RoleTimestamp, keystore.RoleSnapshot, keystore.RoleTargets:
			default:
				return fmt.Errorf("role must be timestamp, snapshot or targets, got %q", role)
			}
			return runRotate(cmd, role, &f)
		},
	}
	f.bind(cmd)
	return cmd
}

func rotateOnlineCmd() *cobra.Command {
	var f rotateFlags

	cmd := &cobra.Command{
		Use:   "online",
		Short: "Rotate RSTUF's online key (timestamp, snapshot, targets and hash bins)",
		Long: "RSTUF signs every online role with one key, so it is replaced everywhere at\n" +
			"once. Once the new root is live the worker re-signs all of them itself.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRotate(cmd, keystore.RoleOnline, &f)
		},
	}
	f.bind(cmd)
	cmd.Flags().StringVar(&f.onlineKeyURI, "online-key-uri", "", "move the online key into a KMS, e.g. awskms:<key id>; left out, a key file is generated")
	cmd.Flags().StringVar(&f.onlinePublicKey, "online-public-key", "", "PEM public key of --online-key-uri")
	return cmd
}

// Each server has its own idea of what an online role is; the other server's
// command would build a root it cannot sign with.
func checkRotateRole(cfg *config.Config, role string) error {
	switch {
	case cfg.IsRSTUF() && role != keystore.RoleRoot && role != keystore.RoleOnline:
		return fmt.Errorf("RSTUF signs timestamp, snapshot and targets with one online key: use 'tuf-kms rotate online'")
	case !cfg.IsRSTUF() && role == keystore.RoleOnline:
		return fmt.Errorf("faynoSync keeps separate keys per online role: use 'tuf-kms rotate role <timestamp|snapshot|targets>'")
	}
	return nil
}

func runRotate(cmd *cobra.Command, role string, f *rotateFlags) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}
	if err := checkRotateRole(cfg, role); err != nil {
		return err
	}
	store, err := loadStore(cfg)
	if err != nil {
		return err
	}
	external, err := loadExternalOnlineKey(cfg, f.onlineKeyURI, f.onlinePublicKey)
	if err != nil {
		return err
	}
	if external != nil {
		if e, ok := store.ByID(external.key.ID); ok && e.Status == keystore.StatusActive {
			return fmt.Errorf("%s is already the active online key", short(external.key.ID))
		}
	}
	snap, err := currentMetadata(cfg, f.trustDir)
	if err != nil {
		return err
	}

	out := cmd.OutOrStdout()
	current, err := currentRoleShape(snap, rootRoleOf(role))
	if err != nil {
		return err
	}

	// The worker signs with exactly one online key.
	if role == keystore.RoleOnline && ((f.keyCount != 0 && f.keyCount != 1) || (f.threshold != 0 && f.threshold != 1)) {
		return fmt.Errorf("RSTUF uses exactly one online key: --keys and --threshold can only be 1")
	}

	keyCount, threshold := f.keyCount, f.threshold
	if keyCount == 0 {
		keyCount = current.keyCount
	}
	if threshold == 0 {
		threshold = current.threshold
	}
	if err := metadata.CheckThreshold(role, threshold, keyCount); err != nil {
		return err
	}
	if err := announceThreshold(out, role, current.threshold, threshold, keyCount, f.assumeYes); err != nil {
		return err
	}
	expirationDays, keepExpiry, err := f.resolveRootExpires(cmd, role, snap)
	if err != nil {
		return err
	}
	// Checked before any key is generated, so a rejected run leaves no files.
	if err := metadata.CheckExpiration("root", expirationDays); err != nil {
		return err
	}
	nextExpiry, err := nextRootExpiry(snap, expirationDays, keepExpiry)
	if err != nil {
		return err
	}
	if err := announceRootExpiry(out, snap, nextExpiry, f.assumeYes); err != nil {
		return err
	}

	// Whatever role is being rotated, the document is root metadata, so it is
	// the root role's threshold that decides how many signatures are needed.
	rootShape, err := currentRoleShape(snap, keystore.RoleRoot)
	if err != nil {
		return err
	}
	rootSigners := store.Active(keystore.RoleRoot)
	if len(rootSigners) == 0 {
		return fmt.Errorf("no active root keys in the keystore: root metadata cannot be signed")
	}

	// One prompt covers reading the old root keys and writing any new ones.
	pass, err := rootPassphrase("Existing passphrase for the root keys", false)
	if err != nil {
		return err
	}

	// Load the signers before generating anything: this proves the passphrase is
	// right, so a typo cannot leave newly generated key files behind.
	signers, err := loadRootSigners(store, rootSigners, pass, rootShape.threshold)
	if err != nil {
		return err
	}

	for _, e := range store.DropPending(role, "") {
		fmt.Fprintf(out, "Discarding key %s from an earlier, unfinished rotation\n", short(e.KeyID))
		if e.File != "" {
			removeQuietly(store.KeyPath(e))
		}
	}

	var newKeys []*keys.Key
	if external != nil {
		store.Add(external.entry(keystore.StatusPending))
	} else {
		newKeys, err = generateRotationKeys(cfg, store, role, "", keyCount, pass)
		if err != nil {
			return err
		}
	}

	change := metadata.RootChange{
		Role:           rootRoleOf(role),
		NewKeys:        publicKeysOf(newKeys),
		Threshold:      threshold,
		ExpirationDays: expirationDays,
		KeepExpiry:     keepExpiry,
	}
	if role == keystore.RoleOnline {
		change.NewKeys = rstufOnlineKeys(newKeys)
		if external != nil {
			change.NewKeys = []metadata.PublicKey{external.publicKey()}
		}
		change.AlsoRoles = []string{keystore.RoleSnapshot, keystore.RoleTargets}
	}
	next, err := metadata.BuildRoot(snap.Root, change)
	if err != nil {
		return err
	}

	version, err := canonical.Int(next["signed"].(canonical.Doc), "version")
	if err != nil {
		return err
	}

	// Sign into memory first; out/ is only touched once everything succeeded,
	// so a failure here cannot destroy the previous rotation's files.
	// The server stops as soon as the threshold is met, so emitting more
	// signatures than that only produces confusing 404s at the end.
	signatures := map[string]canonical.Doc{}
	for i, k := range signers {
		sig, err := k.Sign(next["signed"])
		if err != nil {
			return err
		}
		signatures[fmt.Sprintf("root-old-%d.json", i+1)] = rootSignature(cfg, k.ID, sig)
	}
	if role == keystore.RoleRoot {
		for i, k := range newKeys[:threshold] {
			sig, err := k.Sign(next["signed"])
			if err != nil {
				return err
			}
			signatures[fmt.Sprintf("root-new-%d.json", i+1)] = rootSignature(cfg, k.ID, sig)
		}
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

	onlineDir := ""
	if role != keystore.RoleRoot && external == nil {
		onlineDir, err = exportRotatedOnlineKeys(cfg, newKeys)
		if err != nil {
			return err
		}
	}
	if err := store.Save(); err != nil {
		return err
	}

	fmt.Fprintf(out, "Root metadata version %d -> %d, expires in %d days\n", version-1, version, expirationDays)
	fmt.Fprintln(out)
	fmt.Fprintln(out, "Written:")
	fmt.Fprintf(out, "  %s\n", metadataPath)
	for _, p := range written {
		fmt.Fprintf(out, "  %s\n", p)
	}
	if onlineDir != "" {
		fmt.Fprintf(out, "  %s\n", onlineDir)
		printOnlineKeyWarning(out, onlineDir, cfg.ServerKeyDir(), cfg.ServerLabel())
	} else if external != nil {
		printExternalKeyWarning(out, cfg, external.uri)
	} else {
		fmt.Fprintln(out)
	}

	if cfg.IsRSTUF() {
		printRSTUFRootSteps(out, cfg, metadataPath, written, onlineDir)
	} else {
		printRootSubmitSteps(out, role, metadataPath, written, onlineDir, cfg.ServerKeyDir())
	}
	fmt.Fprintln(out, "\nThe new keys stay 'pending' until 'tuf-kms fetch' sees them live.")
	return nil
}

func printRootSubmitSteps(out io.Writer, role, metadataPath string, signatures []string, onlineDir, serverDir string) {
	panel := "Rotate root keys"
	if role != keystore.RoleRoot {
		panel = "Rotate role keys"
	}

	fmt.Fprintln(out, "Next, in the dashboard:")
	step := 1
	if onlineDir != "" {
		fmt.Fprintf(out, "  %d. Copy %s/* into %s/ on the server\n", step, onlineDir, serverDir)
		step++
	}
	fmt.Fprintf(out, "  %d. TUF -> %s -> Submit metadata -> paste %s\n", step, panel, metadataPath)
	step++
	for _, p := range signatures {
		fmt.Fprintf(out, "  %d. Submit signature -> paste %s\n", step, p)
		step++
	}
	if role != keystore.RoleRoot {
		// Until the server re-signs with the new key, the metadata it serves no
		// longer verifies against the new root. The dashboard calls this step
		// "recommended"; it is not optional.
		fmt.Fprintf(out, "  %d. REQUIRED: %s -> Update metadata files -> role %q\n", step, panel, role)
		fmt.Fprintf(out, "     Without it the repository keeps serving %s signed by the old key\n", role)
		fmt.Fprintf(out, "     and every client fails verification.\n")
		step++
	}
	fmt.Fprintf(out, "  %d. Run 'tuf-kms fetch' once the dashboard reports the update finished\n", step)
}

type roleShape struct {
	keyCount  int
	threshold int
}

func currentRoleShape(snap *trust.Snapshot, role string) (roleShape, error) {
	signed, err := canonical.Object(snap.Root, "signed")
	if err != nil {
		return roleShape{}, fmt.Errorf("current root: %w", err)
	}
	roles, err := canonical.Object(signed, "roles")
	if err != nil {
		return roleShape{}, fmt.Errorf("current root: %w", err)
	}
	entry, err := canonical.Object(roles, role)
	if err != nil {
		return roleShape{}, fmt.Errorf("current root has no role %q: %w", role, err)
	}

	ids, _ := entry["keyids"].([]any)
	threshold, err := canonical.Int(entry, "threshold")
	if err != nil {
		return roleShape{}, fmt.Errorf("role %s: %w", role, err)
	}
	return roleShape{keyCount: len(ids), threshold: int(threshold)}, nil
}

func currentMetadata(cfg *config.Config, trustDir string) (*trust.Snapshot, error) {
	if trustDir != "" {
		return trust.LoadOffline(trustDir)
	}
	metadataURL, err := repoMetadataURL(cfg)
	if err != nil {
		return nil, err
	}
	return trust.Fetch(cfg.TrustDir(), metadataURL)
}

func generateRotationKeys(cfg *config.Config, store *keystore.Store, role, delegatedRole string, count int, pass []byte) ([]*keys.Key, error) {
	out := make([]*keys.Key, 0, count)
	for i := 0; i < count; i++ {
		k, err := keys.Generate(cfg.KeyType)
		if err != nil {
			return nil, err
		}

		dir, rel, keyPass := cfg.OnlineKeysDir(), filepath.Join("keys", "online", k.ID), []byte(nil)
		if role == keystore.RoleRoot {
			dir, rel, keyPass = cfg.RootKeysDir(), filepath.Join("keys", "root", k.ID), pass
		}
		if err := k.Save(filepath.Join(dir, k.ID), keyPass); err != nil {
			return nil, err
		}

		store.Add(keystore.Entry{
			KeyID:         k.ID,
			Role:          role,
			DelegatedRole: delegatedRole,
			KeyType:       k.Type,
			Scheme:        k.Scheme,
			Public:        k.Public,
			File:          rel,
			Status:        keystore.StatusPending,
		})
		out = append(out, k)
	}
	return out, nil
}

// A key whose file is gone (a lost disk, a lost USB stick) is skipped as long
// as the others still reach the threshold: that is how a lost key gets rotated
// out. Any other failure, a wrong passphrase above all, stops the run.
func loadRootSigners(store *keystore.Store, entries []keystore.Entry, pass []byte, threshold int) ([]*keys.Key, error) {
	out := make([]*keys.Key, 0, threshold)
	for _, e := range entries {
		if len(out) == threshold {
			break
		}
		if e.File == "" {
			fmt.Fprintf(os.Stderr, "warning: no private key for root %s, skipping it\n", short(e.KeyID))
			continue
		}
		path := store.KeyPath(e)
		if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "warning: private key file of root %s is missing (%s), skipping it\n", short(e.KeyID), path)
			continue
		}
		k, err := keys.Load(path, pass)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	if len(out) < threshold {
		return nil, fmt.Errorf("root threshold is %d but only %d root private key(s) are available locally", threshold, len(out))
	}
	return out, nil
}

func sortedNames(m map[string]canonical.Doc) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func publicKeysOf(ks []*keys.Key) []metadata.PublicKey {
	return publicKeys(ks)
}

func exportRotatedOnlineKeys(cfg *config.Config, ks []*keys.Key) (string, error) {
	dst := filepath.Join(cfg.OutDir(), "online-keys")
	if err := resetDir(dst); err != nil {
		return "", err
	}
	for _, k := range ks {
		if err := copyFile(filepath.Join(cfg.OnlineKeysDir(), k.ID), filepath.Join(dst, k.ID)); err != nil {
			return "", err
		}
	}
	return dst, nil
}

// A rotation supersedes whatever the previous one left behind: stale files in
// out/ would otherwise be picked up by 'verify' or pasted into the dashboard.
func resetOutputs(cfg *config.Config) error {
	for _, name := range []string{"root-metadata.json", "delegated-rotation-request.json", "bootstrap-payload.json"} {
		removeQuietly(filepath.Join(cfg.OutDir(), name))
	}
	for _, dir := range []string{"signatures", "online-keys"} {
		if err := os.RemoveAll(filepath.Join(cfg.OutDir(), dir)); err != nil {
			return fmt.Errorf("clear %s: %w", dir, err)
		}
	}
	return nil
}

func removeQuietly(path string) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "warning: could not remove %s: %v\n", path, err)
	}
}

// Stale files from a previous run would be pasted into the dashboard by mistake.
func resetDir(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("clear %s: %w", dir, err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}
