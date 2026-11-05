package cli

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/ku9nov/tuf-kms/internal/trust"
)

// A keystore is shaped by the server it was bootstrapped for: separate keys per
// online role for faynoSync, one online key for RSTUF. Pointing it at the other
// server would build root metadata that server cannot sign with.
func checkStoreServer(cfg *config.Config, store *keystore.Store) error {
	have, want := store.Server, cfg.Server
	if have == "" {
		have = config.ServerFaynoSync
	}
	if want == "" {
		want = config.ServerFaynoSync
	}
	if have != want {
		return fmt.Errorf("%s was bootstrapped for server %q but %s says %q: a keystore cannot move between servers, bootstrap a new one",
			keystore.FileName, have, config.FileName, want)
	}
	return nil
}

func loadStore(cfg *config.Config) (*keystore.Store, error) {
	store, err := keystore.Load(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if err := checkStoreServer(cfg, store); err != nil {
		return nil, err
	}
	return store, nil
}

// faynoSync publishes each app under <base>/<admin>/<app>/, RSTUF one repository
// at the storage root.
func repoMetadataURL(cfg *config.Config) (string, error) {
	if !cfg.IsRSTUF() {
		return trust.MetadataURL(cfg.MetadataURL, cfg.Admin, cfg.App)
	}
	if cfg.MetadataURL == "" {
		return "", fmt.Errorf("metadata_url is not set, add it to tuf-kms.yaml or pass --metadata-url to 'tuf-kms init'")
	}
	return cfg.MetadataURL, nil
}

// The trusted root role an online keystore role maps to in root metadata.
func rootRoleOf(role string) string {
	if role == keystore.RoleOnline {
		return keystore.RoleTimestamp
	}
	return role
}

// RSTUF's POST /api/v1/metadata/ wants root wrapped; the faynoSync dashboard
// takes it bare.
func rootSubmission(cfg *config.Config, root canonical.Doc) canonical.Doc {
	if cfg.IsRSTUF() {
		return canonical.Doc{"metadata": canonical.Doc{"root": root}}
	}
	return root
}

func rootSignature(cfg *config.Config, keyID, sig string) canonical.Doc {
	s := canonical.Doc{"keyid": keyID, "sig": sig}
	if cfg.IsRSTUF() {
		return canonical.Doc{"role": "root", "signature": s}
	}
	return s
}

func rstufPost(cfg *config.Config, path, file string) string {
	u, err := url.JoinPath(cfg.APIURL, path)
	if err != nil {
		u = strings.TrimRight(cfg.APIURL, "/") + "/" + path
	}
	return fmt.Sprintf("curl -s -X POST %s -H 'Content-Type: application/json' -d @%s", u, file)
}

func rstufTaskHint(cfg *config.Config) string {
	u, err := url.JoinPath(cfg.APIURL, "api/v1/task/")
	if err != nil {
		u = strings.TrimRight(cfg.APIURL, "/") + "/api/v1/task/"
	}
	return fmt.Sprintf("curl -s '%s?task_id=<task_id>'", u)
}

// RSTUF accepts root first and collects signatures one by one, the same order
// the faynoSync dashboard uses.
func printRSTUFRootSteps(out io.Writer, cfg *config.Config, metadataPath string, signatures []string, onlineDir string) {
	fmt.Fprintln(out, "Next, against the RSTUF API (each POST answers with a task_id):")
	step := 1
	if onlineDir != "" {
		fmt.Fprintf(out, "  %d. Copy %s/* into ONLINE_KEY_DIR on the %s\n", step, onlineDir, cfg.ServerLabel())
		step++
	}
	fmt.Fprintf(out, "  %d. %s\n", step, rstufPost(cfg, "api/v1/metadata/", metadataPath))
	step++
	for _, p := range signatures {
		fmt.Fprintf(out, "  %d. %s\n", step, rstufPost(cfg, "api/v1/metadata/sign", p))
		step++
	}
	fmt.Fprintf(out, "  %d. Check each task with %s\n", step, rstufTaskHint(cfg))
	fmt.Fprintln(out, "     the last signature reports \"Metadata update finished\"")
	step++
	fmt.Fprintf(out, "  %d. Run 'tuf-kms fetch'\n", step)
}

// An online key the RSTUF worker signs with through a KMS (any signer URI but
// fn:), instead of a file tuf-kms generates and the operator copies over. Only
// its public half is ever seen here.
type externalOnlineKey struct {
	uri string
	key *keys.Key
}

func loadExternalOnlineKey(cfg *config.Config, uri, publicPath string) (*externalOnlineKey, error) {
	if uri == "" && publicPath == "" {
		return nil, nil
	}
	if !cfg.IsRSTUF() {
		return nil, fmt.Errorf("--online-key-uri applies to server %s only: faynoSync signs with keys from ONLINE_KEY_DIR", config.ServerRSTUF)
	}
	if uri == "" || publicPath == "" {
		return nil, fmt.Errorf("--online-key-uri and --online-public-key go together: root has to list the public half of the key the worker signs with")
	}
	scheme, rest, ok := strings.Cut(uri, ":")
	if !ok || scheme == "" || rest == "" {
		return nil, fmt.Errorf("--online-key-uri %q is not a signer URI, e.g. awskms:<key id or ARN>", uri)
	}
	if scheme == "fn" {
		return nil, fmt.Errorf("fn: is the key file tuf-kms generates itself: leave out --online-key-uri and --online-public-key for it")
	}

	data, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", publicPath, err)
	}
	k, err := keys.ParsePublicPEM(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", publicPath, err)
	}
	return &externalOnlineKey{uri: uri, key: k}, nil
}

func (x *externalOnlineKey) publicKey() metadata.PublicKey {
	return metadata.PublicKey{ID: x.key.ID, Type: x.key.Type, Scheme: x.key.Scheme, Public: x.key.Public, OnlineKeyURI: x.uri}
}

func (x *externalOnlineKey) entry(status string) keystore.Entry {
	return keystore.Entry{
		KeyID:   x.key.ID,
		Role:    keystore.RoleOnline,
		KeyType: x.key.Type,
		Scheme:  x.key.Scheme,
		Public:  x.key.Public,
		URI:     x.uri,
		Status:  status,
	}
}

func printExternalKeyWarning(w io.Writer, cfg *config.Config, uri string) {
	fmt.Fprintln(w)
	fmt.Fprintf(w, "!! The %s signs through %s: give it credentials allowed\n", cfg.ServerLabel(), uri)
	fmt.Fprintln(w, "!! to sign with that key (RSTUF_AWS_* for awskms, RSTUF_GOOGLE_APPLICATION_CREDENTIALS")
	fmt.Fprintln(w, "!! for gcpkms) BEFORE submitting metadata, otherwise the server cannot sign.")
	fmt.Fprintln(w)
}
