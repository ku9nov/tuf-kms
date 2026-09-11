package keystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Layout of key_info_<app>_<admin>.json and the new_*_keys_info_*.json files
// written by the dashboard's Python scripts. Partial files are fine: the
// rotation scripts emit only the section they touched.
type legacyKey struct {
	KeyID string `json:"key_id"`
	// The scripts call it public_hex even when it holds a PEM block.
	PublicHex     string `json:"public_hex"`
	Public        string `json:"public"`
	File          string `json:"file"`
	Role          string `json:"role"`
	DelegatedRole string `json:"delegation_role_name"`
	KeyType       string `json:"keytype"`
	Scheme        string `json:"scheme"`
}

type legacyFile struct {
	Algorithm string `json:"algorithm"`

	RootKeys      []legacyKey `json:"root_keys"`
	TimestampKeys []legacyKey `json:"timestamp_keys"`
	SnapshotKeys  []legacyKey `json:"snapshot_keys"`
	TargetsKeys   []legacyKey `json:"targets_keys"`
	DelegationKey []legacyKey `json:"delegation_keys"`

	RootThreshold      *int `json:"root_threshold"`
	TimestampThreshold *int `json:"timestamp_threshold"`
	SnapshotThreshold  *int `json:"snapshot_threshold"`
	TargetsThreshold   *int `json:"targets_threshold"`

	DelegationRole *struct {
		Name      string `json:"name"`
		Threshold *int   `json:"threshold"`
	} `json:"delegation_role"`
}

// LegacyKey is one key found in a legacy file, with its private key path already
// resolved against the directory the file lives in.
type LegacyKey struct {
	KeyID         string
	Role          string
	DelegatedRole string
	KeyType       string
	Scheme        string
	Public        string
	// Absolute path to the private key, or "" when the file records no path.
	Path string
}

type LegacyImport struct {
	Algorithm  string
	Keys       []LegacyKey
	Thresholds map[string]int
}

func ParseLegacy(path string) (*LegacyImport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	var f legacyFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	// The scripts always run from the directory holding both the key_info file
	// and the key directories, so "file" is relative to that directory.
	base := filepath.Dir(path)

	out := &LegacyImport{Algorithm: f.Algorithm, Thresholds: map[string]int{}}

	sections := []struct {
		role string
		keys []legacyKey
	}{
		{RoleRoot, f.RootKeys},
		{RoleTimestamp, f.TimestampKeys},
		{RoleSnapshot, f.SnapshotKeys},
		{RoleTargets, f.TargetsKeys},
		{RoleDelegated, f.DelegationKey},
	}

	for _, s := range sections {
		for _, k := range s.keys {
			if k.KeyID == "" {
				return nil, fmt.Errorf("%s: a %s entry has no key_id", path, s.role)
			}

			public := k.Public
			if public == "" {
				public = k.PublicHex
			}

			key := LegacyKey{
				KeyID:         k.KeyID,
				Role:          s.role,
				DelegatedRole: k.DelegatedRole,
				KeyType:       k.KeyType,
				Scheme:        k.Scheme,
				Public:        public,
			}
			if k.File != "" {
				key.Path = filepath.Join(base, k.File)
			}
			out.Keys = append(out.Keys, key)
		}
	}

	if len(out.Keys) == 0 {
		return nil, fmt.Errorf("%s holds no keys", path)
	}

	for role, t := range map[string]*int{
		RoleRoot:      f.RootThreshold,
		RoleTimestamp: f.TimestampThreshold,
		RoleSnapshot:  f.SnapshotThreshold,
		RoleTargets:   f.TargetsThreshold,
	} {
		if t != nil {
			out.Thresholds[role] = *t
		}
	}
	if f.DelegationRole != nil && f.DelegationRole.Name != "" && f.DelegationRole.Threshold != nil {
		out.Thresholds[RoleDelegated+":"+f.DelegationRole.Name] = *f.DelegationRole.Threshold
	}

	return out, nil
}
