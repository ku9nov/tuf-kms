package trust

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	tufmeta "github.com/theupdateframework/go-tuf/v2/metadata"
	tufconfig "github.com/theupdateframework/go-tuf/v2/metadata/config"
	tuffetcher "github.com/theupdateframework/go-tuf/v2/metadata/fetcher"
	tufupdater "github.com/theupdateframework/go-tuf/v2/metadata/updater"
)

const RootFileName = "root.json"

// Snapshot is a verified view of what the repository currently serves.
type Snapshot struct {
	Root      canonical.Doc
	Timestamp canonical.Doc
	Snapshot  canonical.Doc
	Targets   canonical.Doc
	Delegated map[string]canonical.Doc
}

// MetadataURL builds the per-app prefix: <base>/<admin>/<app>/
func MetadataURL(base, admin, app string) (string, error) {
	if base == "" {
		return "", fmt.Errorf("metadata_url is not set, add it to tuf-kms.yaml or pass --metadata-url to 'tuf-kms init'")
	}
	u, err := url.JoinPath(base, admin, app)
	if err != nil {
		return "", fmt.Errorf("build metadata URL: %w", err)
	}
	return u + "/", nil
}

// Fetch runs a full TUF refresh against the repository and stores the verified
// result in dir.
func Fetch(dir, metadataURL string) (*Snapshot, error) {
	return load(dir, metadataURL, false)
}

// LoadOffline verifies a snapshot previously written by Fetch and copied to a
// machine with no network.
func LoadOffline(dir string) (*Snapshot, error) {
	return load(dir, "https://offline.invalid/", true)
}

func load(dir, metadataURL string, offline bool) (*Snapshot, error) {
	rootBytes, err := os.ReadFile(filepath.Join(dir, RootFileName))
	if err != nil {
		return nil, fmt.Errorf("read trusted root: %w (run 'tuf-kms bootstrap generate', or copy a known-good root.json into %s)", err, dir)
	}

	cfg, err := tufconfig.New(metadataURL, rootBytes)
	if err != nil {
		return nil, fmt.Errorf("build updater config: %w", err)
	}
	// We only ever want metadata; the updater still insists on a targets
	// directory, so give it a throwaway one instead of littering trust/.
	targetsDir, err := os.MkdirTemp("", "tuf-kms-targets-")
	if err != nil {
		return nil, fmt.Errorf("create temporary targets directory: %w", err)
	}
	defer os.RemoveAll(targetsDir)

	cfg.LocalMetadataDir = dir
	cfg.LocalTargetsDir = targetsDir
	cfg.Fetcher = tuffetcher.NewDefaultFetcher()
	cfg.UnsafeLocalMode = offline

	up, err := tufupdater.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create updater: %w", err)
	}
	if err := up.Refresh(); err != nil {
		hint := ""
		if strings.Contains(err.Error(), "Verifying root failed") {
			hint = fmt.Sprintf("\n%s does not belong to this repository: it is a different app, "+
				"or the app was bootstrapped from another machine. Fetch a known-good root.json, "+
				"or run 'tuf-kms import' against the installation that owns it.",
				filepath.Join(dir, RootFileName))
		}
		if offline {
			return nil, fmt.Errorf("verify local metadata in %s: %w%s", dir, err, hint)
		}
		return nil, fmt.Errorf("refresh metadata from %s: %w%s", metadataURL, err, hint)
	}

	snap := &Snapshot{Delegated: map[string]canonical.Doc{}}
	for name, dst := range map[string]*canonical.Doc{
		"root":      &snap.Root,
		"timestamp": &snap.Timestamp,
		"snapshot":  &snap.Snapshot,
		"targets":   &snap.Targets,
	} {
		doc, err := canonical.DecodeFile(filepath.Join(dir, name+".json"))
		if err != nil {
			return nil, err
		}
		*dst = doc
	}

	trusted := up.GetTrustedMetadataSet()
	if err := snap.loadDelegated(dir, metadataURL, cfg, trusted.Targets["targets"], offline); err != nil {
		return nil, err
	}
	return snap, nil
}

// The updater only walks delegations while resolving a target path, so delegated
// role metadata is collected here and verified against its delegator.
func (s *Snapshot) loadDelegated(dir, metadataURL string, cfg *tufconfig.UpdaterConfig, targets *tufmeta.Metadata[tufmeta.TargetsType], offline bool) error {
	if targets == nil || targets.Signed.Delegations == nil {
		return nil
	}

	snapshotMeta, err := canonical.Object(mustSigned(s.Snapshot), "meta")
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}

	for _, role := range targets.Signed.Delegations.Roles {
		entry, err := canonical.Object(snapshotMeta, role.Name+".json")
		if err != nil {
			return fmt.Errorf("snapshot has no entry for delegated role %q: %w", role.Name, err)
		}
		version, err := canonical.Int(entry, "version")
		if err != nil {
			return fmt.Errorf("delegated role %q: %w", role.Name, err)
		}

		path := filepath.Join(dir, role.Name+".json")
		var raw []byte
		if offline {
			raw, err = os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("delegated role %q: %w", role.Name, err)
			}
		} else {
			urlPath, err := url.JoinPath(metadataURL, fmt.Sprintf("%d.%s.json", version, role.Name))
			if err != nil {
				return fmt.Errorf("build URL for delegated role %q: %w", role.Name, err)
			}
			raw, err = cfg.Fetcher.DownloadFile(urlPath, cfg.TargetsMaxLength, 0)
			if err != nil {
				return fmt.Errorf("download delegated role %q: %w", role.Name, err)
			}
		}

		delegated, err := tufmeta.Targets().FromBytes(raw)
		if err != nil {
			return fmt.Errorf("parse delegated role %q: %w", role.Name, err)
		}
		if err := targets.VerifyDelegate(role.Name, delegated); err != nil {
			return fmt.Errorf("delegated role %q is not signed by its delegator: %w", role.Name, err)
		}
		if delegated.Signed.Version != version {
			return fmt.Errorf("delegated role %q is version %d but snapshot says %d", role.Name, delegated.Signed.Version, version)
		}
		if delegated.Signed.Expires.Before(time.Now()) {
			return fmt.Errorf("delegated role %q expired on %s", role.Name, delegated.Signed.Expires.Format(time.RFC3339))
		}

		doc, err := canonical.Decode(raw)
		if err != nil {
			return fmt.Errorf("delegated role %q: %w", role.Name, err)
		}
		s.Delegated[role.Name] = doc

		if !offline {
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				return fmt.Errorf("write %s.json: %w", role.Name, err)
			}
		}
	}
	return nil
}

// KeyIDs returns every key ID the repository currently trusts, across root
// roles and targets delegations.
func (s *Snapshot) KeyIDs() []string {
	seen := map[string]bool{}

	if signed, err := canonical.Object(s.Root, "signed"); err == nil {
		if roles, err := canonical.Object(signed, "roles"); err == nil {
			for _, v := range roles {
				role, ok := v.(map[string]any)
				if !ok {
					continue
				}
				ids, _ := role["keyids"].([]any)
				for _, id := range ids {
					if s, ok := id.(string); ok {
						seen[s] = true
					}
				}
			}
		}
	}

	if signed, err := canonical.Object(s.Targets, "signed"); err == nil {
		if delegations, ok := signed["delegations"].(map[string]any); ok {
			if keys, ok := delegations["keys"].(map[string]any); ok {
				for id := range keys {
					seen[id] = true
				}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Thresholds is what the repository actually enforces
func (s *Snapshot) Thresholds() map[string]int {
	out := map[string]int{}

	if signed, err := canonical.Object(s.Root, "signed"); err == nil {
		if roles, err := canonical.Object(signed, "roles"); err == nil {
			for name, v := range roles {
				role, ok := v.(map[string]any)
				if !ok {
					continue
				}
				if t, err := canonical.Int(role, "threshold"); err == nil {
					out[name] = int(t)
				}
			}
		}
	}

	if signed, err := canonical.Object(s.Targets, "signed"); err == nil {
		if delegations, ok := signed["delegations"].(map[string]any); ok {
			roles, _ := delegations["roles"].([]any)
			for _, r := range roles {
				role, ok := r.(map[string]any)
				if !ok {
					continue
				}
				name, _ := role["name"].(string)
				if name == "" {
					continue
				}
				if t, err := canonical.Int(role, "threshold"); err == nil {
					out["delegated:"+name] = int(t)
				}
			}
		}
	}

	return out
}

func (s *Snapshot) Version(role string) (int64, error) {
	var doc canonical.Doc
	switch role {
	case "root":
		doc = s.Root
	case "timestamp":
		doc = s.Timestamp
	case "snapshot":
		doc = s.Snapshot
	case "targets":
		doc = s.Targets
	default:
		doc = s.Delegated[role]
	}
	if doc == nil {
		return 0, fmt.Errorf("no metadata for role %q", role)
	}
	signed, err := canonical.Object(doc, "signed")
	if err != nil {
		return 0, fmt.Errorf("%s: %w", role, err)
	}
	return canonical.Int(signed, "version")
}

func (s *Snapshot) Expires(role string) (string, error) {
	doc := s.Targets
	switch role {
	case "root":
		doc = s.Root
	case "timestamp":
		doc = s.Timestamp
	case "snapshot":
		doc = s.Snapshot
	case "targets":
	default:
		doc = s.Delegated[role]
	}
	signed, err := canonical.Object(doc, "signed")
	if err != nil {
		return "", err
	}
	return canonical.String(signed, "expires")
}

func (s *Snapshot) DelegatedNames() []string {
	names := make([]string, 0, len(s.Delegated))
	for name := range s.Delegated {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func mustSigned(doc canonical.Doc) canonical.Doc {
	signed, _ := canonical.Object(doc, "signed")
	if signed == nil {
		return canonical.Doc{}
	}
	return signed
}
