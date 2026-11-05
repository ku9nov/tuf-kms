package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/metadata"
	"github.com/ku9nov/tuf-kms/internal/trust"
	"github.com/spf13/cobra"
)

func verifyCmd() *cobra.Command {
	var trustDir string

	cmd := &cobra.Command{
		Use:   "verify [file]",
		Short: "Check generated metadata before submitting it",
		Long: "Runs the checks the server would run: version increase, expiry bounds,\n" +
			"signature validity and threshold. With no argument it verifies whatever\n" +
			"the last rotation left in out/.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ""
			if len(args) == 1 {
				path = args[0]
			}
			return runVerify(cmd, path, trustDir)
		},
	}

	cmd.Flags().StringVar(&trustDir, "trust-dir", "", "use metadata from this directory instead of fetching")
	return cmd
}

func runVerify(cmd *cobra.Command, path, trustDir string) error {
	cfg, err := config.Load(flagDir)
	if err != nil {
		return err
	}
	if trustDir == "" {
		trustDir = cfg.TrustDir()
	}
	if path == "" {
		path, err = lastOutput(cfg)
		if err != nil {
			return err
		}
	}
	doc, err := canonical.DecodeFile(path)
	if err != nil {
		return err
	}

	signatures, err := loadSignatureFiles(filepath.Join(cfg.OutDir(), "signatures"))
	if err != nil {
		return err
	}

	var inputs []metadata.VerifyInput
	against := "trusted metadata in " + trustDir
	if root, ok := bootstrapRoot(doc); ok {
		in, err := bootstrapVerifyInput(root, signatures["root"])
		if err != nil {
			return err
		}
		inputs = append(inputs, in)
		against = "the root role it defines (bootstrap: nothing is trusted yet)"
	} else {
		snap, err := trust.LoadOffline(trustDir)
		if err != nil {
			return err
		}

		parts := documentsToVerify(doc)

		// A rotation request carries the role definition it is meant to satisfy:
		// the delegated metadata is signed by the keys the new targets document
		// introduces, not by the ones currently trusted.
		var authority canonical.Doc
		for _, part := range parts {
			if part.role == "targets" && len(parts) > 1 {
				authority = part.doc
			}
		}

		for _, part := range parts {
			in, err := verifyInputFor(snap, authority, part.role, part.doc, signatures[part.role])
			if err != nil {
				return err
			}
			inputs = append(inputs, in)
		}
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(out, "Verifying %s\n", path)
	fmt.Fprintf(out, "against %s\n\n", against)

	failures := 0
	for _, in := range inputs {
		checks, err := metadata.Verify(in)
		if err != nil {
			return err
		}

		fmt.Fprintf(out, "%s:\n", in.Role)
		for _, c := range checks {
			mark := "ok  "
			switch {
			case c.OK:
			case c.Warning:
				mark = "warn"
			default:
				mark = "FAIL"
				failures++
			}
			line := fmt.Sprintf("  %s %s", mark, c.Name)
			if c.Note != "" {
				line += "  (" + c.Note + ")"
			}
			fmt.Fprintln(out, line)
		}
		fmt.Fprintln(out)
	}

	if failures > 0 {
		return fmt.Errorf("%d check(s) failed, do not submit this metadata", failures)
	}
	fmt.Fprintln(out, "All checks passed.")
	return nil
}

type docPart struct {
	role string
	doc  canonical.Doc
}

// A rotation request carries two documents; everything else is one.
func documentsToVerify(doc canonical.Doc) []docPart {
	role, _ := canonical.String(doc, "role")
	meta, err := canonical.Object(doc, "metadata")
	if err == nil && role == "" {
		// RSTUF's root update wraps root as {"metadata": {"root": ...}}.
		if root, err := canonical.Object(meta, "root"); err == nil {
			return []docPart{{role: "root", doc: root}}
		}
	}
	if err == nil && role != "" {
		var parts []docPart
		for name, v := range meta {
			if inner, ok := v.(map[string]any); ok {
				parts = append(parts, docPart{role: name, doc: inner})
			}
		}
		sort.Slice(parts, func(i, j int) bool { return parts[i].role < parts[j].role })
		return parts
	}

	signed, err := canonical.Object(doc, "signed")
	if err != nil {
		return []docPart{{role: "root", doc: doc}}
	}
	name, _ := canonical.String(signed, "_type")
	if name == "" {
		name = "root"
	}
	return []docPart{{role: name, doc: doc}}
}

func verifyInputFor(snap *trust.Snapshot, authority canonical.Doc, role string, doc canonical.Doc, sigs []metadata.Signature) (metadata.VerifyInput, error) {
	in := metadata.VerifyInput{Role: role, Doc: doc, Signatures: append(sigs, embeddedSignatures(doc)...)}

	version, err := snap.Version(role)
	if err == nil {
		in.TrustedVersion = version
	}

	keyIDs, threshold, keySet, err := trustedRoleKeys(snap, role)
	if err != nil {
		return in, err
	}
	if authority != nil && role != "targets" {
		if ids, t, set, ok := delegationFromDoc(authority, role); ok {
			keyIDs, threshold, keySet = ids, t, set
		}
	}
	in.TrustedKeyIDs = keyIDs
	in.TrustedThreshold = threshold
	in.TrustedKeys = keySet
	return in, nil
}

// Signatures already embedded in the document count as well.
func embeddedSignatures(doc canonical.Doc) []metadata.Signature {
	var out []metadata.Signature
	embedded, _ := doc["signatures"].([]any)
	for _, s := range embedded {
		entry, ok := s.(map[string]any)
		if !ok {
			continue
		}
		keyid, _ := entry["keyid"].(string)
		sig, _ := entry["sig"].(string)
		if keyid != "" && sig != "" {
			out = append(out, metadata.Signature{KeyID: keyid, Sig: sig})
		}
	}
	return out
}

// A bootstrap payload wraps the first root under metadata.root next to the
// repository settings. RSTUF's root update wraps it the same way, but carries
// no settings and has a predecessor to be checked against.
func bootstrapRoot(doc canonical.Doc) (canonical.Doc, bool) {
	if _, isRequest := doc["role"]; isRequest {
		return nil, false
	}
	if _, err := canonical.Object(doc, "settings"); err != nil {
		return nil, false
	}
	meta, err := canonical.Object(doc, "metadata")
	if err != nil {
		return nil, false
	}
	root, err := canonical.Object(meta, "root")
	if err != nil {
		return nil, false
	}
	return root, true
}

// The first root has no predecessor, so it has to satisfy its own root role.
// trust/ is not consulted: right after 'bootstrap generate' it holds only this
// same root.
func bootstrapVerifyInput(root canonical.Doc, sigs []metadata.Signature) (metadata.VerifyInput, error) {
	signed, err := canonical.Object(root, "signed")
	if err != nil {
		return metadata.VerifyInput{}, fmt.Errorf("bootstrap root: %w", err)
	}
	roles, err := canonical.Object(signed, "roles")
	if err != nil {
		return metadata.VerifyInput{}, fmt.Errorf("bootstrap root: %w", err)
	}
	rootRole, err := canonical.Object(roles, "root")
	if err != nil {
		return metadata.VerifyInput{}, fmt.Errorf("bootstrap root: %w", err)
	}
	threshold, err := canonical.Int(rootRole, "threshold")
	if err != nil {
		return metadata.VerifyInput{}, fmt.Errorf("bootstrap root role: %w", err)
	}
	if threshold < 1 {
		return metadata.VerifyInput{}, fmt.Errorf("bootstrap root role: threshold %d, must be at least 1", threshold)
	}

	return metadata.VerifyInput{
		Role:             "root",
		Doc:              root,
		Signatures:       append(sigs, embeddedSignatures(root)...),
		TrustedKeys:      publicKeysOfDoc(signed["keys"]),
		TrustedKeyIDs:    stringsOf(rootRole["keyids"]),
		TrustedThreshold: int(threshold),
	}, nil
}

// Reads a delegated role's definition out of a targets document.
func delegationFromDoc(targets canonical.Doc, role string) ([]string, int, map[string]metadata.PublicKey, bool) {
	signed, err := canonical.Object(targets, "signed")
	if err != nil {
		return nil, 0, nil, false
	}
	delegations, err := canonical.Object(signed, "delegations")
	if err != nil {
		return nil, 0, nil, false
	}
	roles, ok := delegations["roles"].([]any)
	if !ok {
		return nil, 0, nil, false
	}

	for _, r := range roles {
		entry, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := entry["name"].(string); name != role {
			continue
		}
		threshold, err := canonical.Int(entry, "threshold")
		if err != nil {
			return nil, 0, nil, false
		}
		return stringsOf(entry["keyids"]), int(threshold), publicKeysOfDoc(delegations["keys"]), true
	}
	return nil, 0, nil, false
}

// Root documents are authorised by the root role, delegated ones by their
// delegator's delegation entry.
func trustedRoleKeys(snap *trust.Snapshot, role string) ([]string, int, map[string]metadata.PublicKey, error) {
	rootSigned, err := canonical.Object(snap.Root, "signed")
	if err != nil {
		return nil, 0, nil, err
	}

	if role == "root" || role == "timestamp" || role == "snapshot" || role == "targets" {
		lookup := "root"
		if role == "targets" {
			lookup = "targets"
		}
		roles, err := canonical.Object(rootSigned, "roles")
		if err != nil {
			return nil, 0, nil, err
		}
		entry, err := canonical.Object(roles, lookup)
		if err != nil {
			return nil, 0, nil, err
		}
		threshold, _ := canonical.Int(entry, "threshold")
		return stringsOf(entry["keyids"]), int(threshold), publicKeysOfDoc(rootSigned["keys"]), nil
	}

	targetsSigned, err := canonical.Object(snap.Targets, "signed")
	if err != nil {
		return nil, 0, nil, err
	}
	delegations, err := canonical.Object(targetsSigned, "delegations")
	if err != nil {
		return nil, 0, nil, err
	}
	roles, _ := delegations["roles"].([]any)
	for _, r := range roles {
		entry, ok := r.(map[string]any)
		if !ok {
			continue
		}
		if name, _ := entry["name"].(string); name != role {
			continue
		}
		threshold, _ := canonical.Int(entry, "threshold")
		return stringsOf(entry["keyids"]), int(threshold), publicKeysOfDoc(delegations["keys"]), nil
	}
	return nil, 0, publicKeysOfDoc(delegations["keys"]), nil
}

func publicKeysOfDoc(raw any) map[string]metadata.PublicKey {
	out := map[string]metadata.PublicKey{}
	docs, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	for id, v := range docs {
		entry, ok := v.(map[string]any)
		if !ok {
			continue
		}
		keyval, _ := entry["keyval"].(map[string]any)
		public, _ := keyval["public"].(string)
		keytype, _ := entry["keytype"].(string)
		scheme, _ := entry["scheme"].(string)
		if public != "" && keytype != "" {
			out[id] = metadata.PublicKey{ID: id, Type: keytype, Scheme: scheme, Public: public}
		}
	}
	return out
}

func stringsOf(v any) []string {
	items, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func lastOutput(cfg *config.Config) (string, error) {
	for _, name := range []string{"delegated-rotation-request.json", "root-metadata.json", "bootstrap-payload.json"} {
		path := filepath.Join(cfg.OutDir(), name)
		if _, err := os.Stat(path); err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("nothing to verify in %s, run a rotation first or pass a file", cfg.OutDir())
}

// Signature files are grouped by the role they belong to: the bare {keyid, sig}
// form the root panel wants has no role, so it is attributed to root metadata.
func loadSignatureFiles(dir string) (map[string][]metadata.Signature, error) {
	out := map[string][]metadata.Signature{}

	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}

	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		doc, err := canonical.DecodeFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}

		if inner, err := canonical.Object(doc, "signature"); err == nil {
			role, _ := canonical.String(doc, "role")
			keyid, _ := canonical.String(inner, "keyid")
			sig, _ := canonical.String(inner, "sig")
			out[role] = append(out[role], metadata.Signature{KeyID: keyid, Sig: sig})
			continue
		}

		keyid, err := canonical.String(doc, "keyid")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		sig, err := canonical.String(doc, "sig")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out["root"] = append(out["root"], metadata.Signature{KeyID: keyid, Sig: sig})
	}
	return out, nil
}
