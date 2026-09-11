package metadata

import (
	"testing"
	"time"

	"github.com/ku9nov/tuf-kms/internal/canonical"
)

func currentTargets(t *testing.T) (canonical.Doc, PublicKey, PublicKey) {
	t.Helper()
	alpha := newKeys(t, 1)[0]
	beta := newKeys(t, 1)[0]

	return canonical.Doc{
		"signatures": []any{},
		"signed": canonical.Doc{
			"_type":        "targets",
			"spec_version": specVersion,
			"version":      2,
			"expires":      "2026-09-01T00:00:00Z",
			"targets":      canonical.Doc{},
			"delegations": canonical.Doc{
				"keys": canonical.Doc{
					alpha.ID: keyObject(alpha),
					beta.ID:  keyObject(beta),
				},
				"roles": []any{
					canonical.Doc{"name": "alpha", "keyids": []any{alpha.ID}, "threshold": 1, "terminating": false, "paths": []any{"a/*"}},
					canonical.Doc{"name": "beta", "keyids": []any{beta.ID}, "threshold": 1, "terminating": false, "paths": []any{"b/*"}},
				},
			},
		},
	}, alpha, beta
}

func TestBuildTargetsReplacesOnlyTheChosenRole(t *testing.T) {
	current, alpha, beta := currentTargets(t)
	replacement := newKeys(t, 2)

	next, err := BuildTargets(current, DelegatedChange{Role: "alpha", NewKeys: replacement, Threshold: 2, ExpirationDays: 30})
	if err != nil {
		t.Fatal(err)
	}

	signed := signedOf(t, next)
	if v, _ := canonical.Int(signed, "version"); v != 3 {
		t.Fatalf("version %d, want 3", v)
	}

	delegations := signed["delegations"].(canonical.Doc)
	keyDocs := delegations["keys"].(canonical.Doc)
	if _, ok := keyDocs[alpha.ID]; ok {
		t.Fatal("the replaced alpha key is still present")
	}
	if _, ok := keyDocs[beta.ID]; !ok {
		t.Fatal("beta's key was removed while rotating alpha")
	}
	for _, k := range replacement {
		if _, ok := keyDocs[k.ID]; !ok {
			t.Fatalf("new key %s missing", k.ID)
		}
	}

	roles := delegations["roles"].([]any)
	for _, r := range roles {
		role := r.(map[string]any)
		switch role["name"] {
		case "alpha":
			if len(stringList(role["keyids"])) != 2 || role["threshold"] != 2 {
				t.Fatalf("alpha not updated: %v", role)
			}
		case "beta":
			if ids := stringList(role["keyids"]); len(ids) != 1 || ids[0] != beta.ID {
				t.Fatalf("beta changed: %v", role)
			}
		}
	}
	if len(next["signatures"].([]any)) != 0 {
		t.Fatal("the new targets document must be unsigned")
	}
}

func TestBuildTargetsKeepsKeySharedWithAnotherRole(t *testing.T) {
	current, alpha, _ := currentTargets(t)

	// Let beta use alpha's key too.
	roles := signedOf(t, current)["delegations"].(canonical.Doc)["roles"].([]any)
	roles[1].(canonical.Doc)["keyids"] = []any{alpha.ID}

	next, err := BuildTargets(current, DelegatedChange{Role: "alpha", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	keyDocs := signedOf(t, next)["delegations"].(canonical.Doc)["keys"].(canonical.Doc)
	if _, ok := keyDocs[alpha.ID]; !ok {
		t.Fatal("a key still used by beta was removed")
	}
}

func TestBuildTargetsDoesNotTouchTheInput(t *testing.T) {
	current, _, _ := currentTargets(t)
	before, err := canonical.Encode(current)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := BuildTargets(current, DelegatedChange{Role: "alpha", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 30}); err != nil {
		t.Fatal(err)
	}
	after, err := canonical.Encode(current)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("BuildTargets mutated the document it was given")
	}
}

func TestBuildTargetsRejectsUnknownRoleAndBadThreshold(t *testing.T) {
	current, _, _ := currentTargets(t)

	if _, err := BuildTargets(current, DelegatedChange{Role: "gamma", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: 30}); err == nil {
		t.Fatal("expected an error for a role that is not delegated")
	}
	if _, err := BuildTargets(current, DelegatedChange{Role: "alpha", NewKeys: newKeys(t, 1), Threshold: 2, ExpirationDays: 30}); err == nil {
		t.Fatal("expected an error for a threshold above the key count")
	}
	if _, err := BuildTargets(current, DelegatedChange{Role: "alpha", NewKeys: newKeys(t, 1), Threshold: 1, ExpirationDays: MaxTargetsExpirationDays + 1}); err == nil {
		t.Fatal("expected an error for expiry beyond the server limit")
	}
}

func TestBuildDelegatedBumpsVersionAndClearsSignatures(t *testing.T) {
	current := canonical.Doc{
		"signatures": []any{canonical.Doc{"keyid": "x", "sig": "y"}},
		"signed": canonical.Doc{
			"_type":        "targets",
			"spec_version": specVersion,
			"version":      4,
			"expires":      "2026-09-01T00:00:00Z",
			"targets":      canonical.Doc{"pkg/app": canonical.Doc{"length": 10}},
		},
	}
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)

	next, err := BuildDelegated(current, 90, now)
	if err != nil {
		t.Fatal(err)
	}
	signed := signedOf(t, next)
	if v, _ := canonical.Int(signed, "version"); v != 5 {
		t.Fatalf("version %d, want 5", v)
	}
	if got, _ := canonical.String(signed, "expires"); got != now.AddDate(0, 0, 90).Format(timeFormat) {
		t.Fatalf("expires %s", got)
	}
	if len(next["signatures"].([]any)) != 0 {
		t.Fatal("signatures must be cleared")
	}
	if _, ok := signed["targets"].(canonical.Doc)["pkg/app"]; !ok {
		t.Fatal("the targets payload must be preserved")
	}
}

func TestBuildRotationRequestShape(t *testing.T) {
	req := BuildRotationRequest("alpha", canonical.Doc{"signed": 1}, canonical.Doc{"signed": 2})

	if req["role"] != "alpha" || req["delegator"] != "targets" {
		t.Fatalf("got %v", req)
	}
	meta := req["metadata"].(canonical.Doc)
	if _, ok := meta["targets"]; !ok {
		t.Fatal("missing targets metadata")
	}
	if _, ok := meta["alpha"]; !ok {
		t.Fatal("missing delegated metadata keyed by the role name")
	}
}

func TestRemainingDays(t *testing.T) {
	now := time.Date(2026, 8, 21, 12, 0, 0, 0, time.UTC)

	if got := RemainingDays("2026-08-27T13:00:00Z", now); got != 7 {
		t.Fatalf("got %d, want 7", got)
	}
	if got := RemainingDays("2020-01-01T00:00:00Z", now); got != MinExpirationDays {
		t.Fatalf("expired metadata should fall back to the minimum, got %d", got)
	}
	if got := RemainingDays("not a date", now); got != MinExpirationDays {
		t.Fatalf("got %d", got)
	}
}
