package keystore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const FileName = "keystore.json"

const (
	StatusActive  = "active"
	StatusPending = "pending"
	StatusRetired = "retired"
)

const (
	RoleRoot      = "root"
	RoleTimestamp = "timestamp"
	RoleSnapshot  = "snapshot"
	RoleTargets   = "targets"
	RoleDelegated = "delegated"
	// RSTUF signs timestamp, snapshot, targets and its delegations with this
	// one key.
	RoleOnline = "online"
)

type Entry struct {
	KeyID string `json:"key_id"`
	Role  string `json:"role"`
	// Only set when Role is "delegated": the name of the delegated role.
	DelegatedRole string `json:"delegated_role,omitempty"`
	KeyType       string `json:"keytype"`
	Scheme        string `json:"scheme"`
	Public        string `json:"public"`
	File          string `json:"file"` // relative to the store directory
	// Where the server signs with a key it holds outside ONLINE_KEY_DIR, e.g.
	// awskms:<key id>. Such a key never has a File.
	URI       string    `json:"uri,omitempty"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
}

// Group is the unit a rotation replaces: a built-in role, or one delegated role.
func (e Entry) Group() string {
	if e.Role == RoleDelegated {
		return RoleDelegated + ":" + e.DelegatedRole
	}
	return e.Role
}

type Store struct {
	// The server this keystore was bootstrapped for; empty means faynoSync,
	// which predates the field.
	Server     string         `json:"server,omitempty"`
	Thresholds map[string]int `json:"thresholds"`
	Keys       []Entry        `json:"keys"`

	dir string
}

func New(dir string) *Store {
	return &Store{Thresholds: map[string]int{}, dir: dir}
}

func Load(dir string) (*Store, error) {
	path := filepath.Join(dir, FileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s not found in %s, run 'tuf-kms bootstrap generate' or 'tuf-kms import' first", FileName, dir)
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	s := New(dir)
	if err := json.Unmarshal(data, s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if s.Thresholds == nil {
		s.Thresholds = map[string]int{}
	}
	s.dir = dir
	return s, nil
}

func (s *Store) Save() error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal keystore: %w", err)
	}
	path := filepath.Join(s.dir, FileName)
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func (s *Store) Add(e Entry) {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	s.Keys = append(s.Keys, e)
}

func (s *Store) KeyPath(e Entry) string {
	if filepath.IsAbs(e.File) {
		return e.File
	}
	return filepath.Join(s.dir, e.File)
}

func (s *Store) ByID(keyID string) (Entry, bool) {
	for _, e := range s.Keys {
		if e.KeyID == keyID {
			return e, true
		}
	}
	return Entry{}, false
}

func (s *Store) filter(status, role, delegatedRole string) []Entry {
	var out []Entry
	for _, e := range s.Keys {
		if e.Status != status || e.Role != role {
			continue
		}
		if role == RoleDelegated && e.DelegatedRole != delegatedRole {
			continue
		}
		out = append(out, e)
	}
	return out
}

func (s *Store) Active(role string) []Entry  { return s.filter(StatusActive, role, "") }
func (s *Store) Pending(role string) []Entry { return s.filter(StatusPending, role, "") }

func (s *Store) ActiveDelegated(delegatedRole string) []Entry {
	return s.filter(StatusActive, RoleDelegated, delegatedRole)
}

func (s *Store) PendingDelegated(delegatedRole string) []Entry {
	return s.filter(StatusPending, RoleDelegated, delegatedRole)
}

// Promote is called once the new keys are visible in live metadata. Keys that
// were pending become active, and the keys they replaced become retired.
// Nothing is promoted before the server confirms, so a failed submission cannot
// leave the store pointing at keys the server does not trust.
func (s *Store) Promote(keyIDs []string) {
	promoted := map[string]bool{}
	for _, id := range keyIDs {
		promoted[id] = true
	}

	groups := map[string]bool{}
	for i := range s.Keys {
		e := &s.Keys[i]
		if promoted[e.KeyID] && e.Status == StatusPending {
			e.Status = StatusActive
			groups[e.Group()] = true
		}
	}

	for i := range s.Keys {
		e := &s.Keys[i]
		if e.Status == StatusActive && groups[e.Group()] && !promoted[e.KeyID] {
			e.Status = StatusRetired
		}
	}
}

// SyncThresholds replaces the recorded thresholds with what the repository
// enforces and reports what changed.
func (s *Store) SyncThresholds(live map[string]int) map[string][2]int {
	changed := map[string][2]int{}
	for group, want := range live {
		if have, ok := s.Thresholds[group]; !ok || have != want {
			changed[group] = [2]int{have, want}
		}
	}
	for group, have := range s.Thresholds {
		if _, ok := live[group]; !ok {
			changed[group] = [2]int{have, 0}
		}
	}

	s.Thresholds = map[string]int{}
	for group, want := range live {
		s.Thresholds[group] = want
	}
	return changed
}

// Forget drops the private key file reference of one entry, keeping the entry
// itself: which key signed what, and when, stays on the record.
func (s *Store) Forget(keyID string) (string, bool) {
	for i := range s.Keys {
		e := &s.Keys[i]
		if e.KeyID != keyID || e.File == "" {
			continue
		}
		path := s.KeyPath(*e)
		e.File = ""
		return path, true
	}
	return "", false
}

func (s *Store) Sorted() []Entry {
	out := append([]Entry(nil), s.Keys...)
	rank := map[string]int{RoleRoot: 0, RoleOnline: 1, RoleTargets: 2, RoleSnapshot: 3, RoleTimestamp: 4, RoleDelegated: 5}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Role] != rank[out[j].Role] {
			return rank[out[i].Role] < rank[out[j].Role]
		}
		if out[i].DelegatedRole != out[j].DelegatedRole {
			return out[i].DelegatedRole < out[j].DelegatedRole
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

// DropPending removes the pending keys of one group and returns them, so a
// repeated rotation supersedes the previous attempt instead of piling up.
func (s *Store) DropPending(role, delegatedRole string) []Entry {
	group := Entry{Role: role, DelegatedRole: delegatedRole}.Group()

	var dropped []Entry
	kept := s.Keys[:0]
	for _, e := range s.Keys {
		if e.Status == StatusPending && e.Group() == group {
			dropped = append(dropped, e)
			continue
		}
		kept = append(kept, e)
	}
	s.Keys = kept
	return dropped
}
