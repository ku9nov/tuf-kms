package metadata

import (
	"fmt"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

const specVersion = "1.0.31"

const timeFormat = "2006-01-02T15:04:05Z"

type PublicKey struct {
	ID     string
	Type   string
	Scheme string
	Public string
	// RSTUF's worker loads the private key from this URI, so it has to be in
	// root before root is signed. Empty for faynoSync.
	OnlineKeyURI string
}

type Role struct {
	ExpirationDays int
	Threshold      int
	Keys           []PublicKey
}

type Delegation struct {
	Name        string
	Paths       []string
	Threshold   int
	Terminating bool
	Keys        []PublicKey
}

type BootstrapInput struct {
	AppName    string
	Root       Role
	Timestamp  Role
	Snapshot   Role
	Targets    Role
	Delegation Delegation
	// RSTUF: timestamp, snapshot and targets list the same single key.
	SharedOnlineKey bool
	Now             time.Time
}

type BinsRole struct {
	Count          int
	ExpirationDays int
}

func (in BootstrapInput) validate() error {
	roles := map[string]Role{
		"root":      in.Root,
		"timestamp": in.Timestamp,
		"snapshot":  in.Snapshot,
		"targets":   in.Targets,
	}
	for name, r := range roles {
		if err := CheckExpiration(name, r.ExpirationDays); err != nil {
			return err
		}
		if err := CheckThreshold(name, r.Threshold, len(r.Keys)); err != nil {
			return err
		}
	}
	return nil
}

func (in BootstrapInput) validateDelegation() error {
	if in.Delegation.Name == "" {
		return fmt.Errorf("delegation role name is empty")
	}
	return CheckThreshold(in.Delegation.Name, in.Delegation.Threshold, len(in.Delegation.Keys))
}

// RSTUF derives succinct hash bin names from the bit length, so anything but a
// power of two would silently become fewer bins.
func (b BinsRole) Validate() error {
	if b.Count < 2 || b.Count > 16384 || b.Count&(b.Count-1) != 0 {
		return fmt.Errorf("number of hash bins %d is invalid: must be a power of two from 2 to 16384", b.Count)
	}
	return CheckExpiration("bins", b.ExpirationDays)
}

// BuildBootstrapRoot returns the unsigned root document. Sign it, then pass the
// signed document to BuildBootstrapPayload.
func BuildBootstrapRoot(in BootstrapInput) (canonical.Doc, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}

	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	keys := canonical.Doc{}
	for _, k := range in.Root.Keys {
		if _, seen := keys[k.ID]; seen {
			return nil, fmt.Errorf("key %s is used twice", k.ID)
		}
		keys[k.ID] = keyObject(k)
	}
	online := map[string]bool{}
	for _, r := range []Role{in.Timestamp, in.Snapshot, in.Targets} {
		for _, k := range r.Keys {
			_, seen := keys[k.ID]
			if seen && !(in.SharedOnlineKey && online[k.ID]) {
				return nil, fmt.Errorf("key %s is used twice", k.ID)
			}
			keys[k.ID] = keyObject(k)
			online[k.ID] = true
		}
	}

	signed := canonical.Doc{
		"_type":               "root",
		"version":             1,
		"spec_version":        specVersion,
		"expires":             now.AddDate(0, 0, in.Root.ExpirationDays).Format(timeFormat),
		"consistent_snapshot": true,
		"keys":                keys,
		"roles": canonical.Doc{
			"root":      roleObject(in.Root),
			"timestamp": roleObject(in.Timestamp),
			"snapshot":  roleObject(in.Snapshot),
			"targets":   roleObject(in.Targets),
		},
	}

	return canonical.Doc{"signatures": []any{}, "signed": signed}, nil
}

func BuildBootstrapPayload(in BootstrapInput, signedRoot canonical.Doc) (canonical.Doc, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if err := in.validateDelegation(); err != nil {
		return nil, err
	}

	delegationKeys := canonical.Doc{}
	delegationKeyIDs := make([]any, 0, len(in.Delegation.Keys))
	for _, k := range in.Delegation.Keys {
		delegationKeys[k.ID] = keyObject(k)
		delegationKeyIDs = append(delegationKeyIDs, k.ID)
	}

	paths := make([]any, 0, len(in.Delegation.Paths))
	for _, p := range in.Delegation.Paths {
		paths = append(paths, p)
	}

	payload := canonical.Doc{
		"settings": canonical.Doc{
			"roles": canonical.Doc{
				"root":      canonical.Doc{"expiration": in.Root.ExpirationDays},
				"timestamp": canonical.Doc{"expiration": in.Timestamp.ExpirationDays},
				"snapshot":  canonical.Doc{"expiration": in.Snapshot.ExpirationDays},
				"targets":   canonical.Doc{"expiration": in.Targets.ExpirationDays},
				"delegations": canonical.Doc{
					"keys": delegationKeys,
					"roles": []any{canonical.Doc{
						"name":        in.Delegation.Name,
						"terminating": in.Delegation.Terminating,
						"keyids":      delegationKeyIDs,
						"threshold":   in.Delegation.Threshold,
						"paths":       paths,
					}},
				},
			},
		},
		"metadata": canonical.Doc{"root": signedRoot},
		"appName":  in.AppName,
	}

	return payload, nil
}

// BuildRSTUFBootstrapPayload is the body of RSTUF's POST /api/v1/bootstrap/.
// Delegation is by hash bins, all signed by the online key, as RSTUF's own
// ceremony sets it up by default.
func BuildRSTUFBootstrapPayload(in BootstrapInput, bins BinsRole, signedRoot canonical.Doc) (canonical.Doc, error) {
	if err := in.validate(); err != nil {
		return nil, err
	}
	if err := bins.Validate(); err != nil {
		return nil, err
	}

	return canonical.Doc{
		"settings": canonical.Doc{
			"roles": canonical.Doc{
				"root":      canonical.Doc{"expiration": in.Root.ExpirationDays},
				"timestamp": canonical.Doc{"expiration": in.Timestamp.ExpirationDays},
				"snapshot":  canonical.Doc{"expiration": in.Snapshot.ExpirationDays},
				"targets":   canonical.Doc{"expiration": in.Targets.ExpirationDays},
				"bins": canonical.Doc{
					"expiration":               bins.ExpirationDays,
					"number_of_delegated_bins": bins.Count,
				},
			},
		},
		"metadata": canonical.Doc{"root": signedRoot},
	}, nil
}

func keyObject(k PublicKey) canonical.Doc {
	doc := canonical.Doc{
		"keytype": k.Type,
		"scheme":  k.Scheme,
		"keyval":  canonical.Doc{"public": k.Public},
	}
	if k.OnlineKeyURI != "" {
		doc["x-rstuf-online-key-uri"] = k.OnlineKeyURI
	}
	return doc
}

func roleObject(r Role) canonical.Doc {
	ids := make([]any, 0, len(r.Keys))
	for _, k := range r.Keys {
		ids = append(ids, k.ID)
	}
	return canonical.Doc{"keyids": ids, "threshold": r.Threshold}
}
