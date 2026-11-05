package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ku9nov/tuf-kms/internal/canonical"
	"github.com/ku9nov/tuf-kms/internal/config"
	"github.com/ku9nov/tuf-kms/internal/keys"
	"github.com/ku9nov/tuf-kms/internal/keystore"
)

func TestRotateCommandsMatchTheServer(t *testing.T) {
	faynoSync := &config.Config{Server: config.ServerFaynoSync}
	rstuf := &config.Config{Server: config.ServerRSTUF}

	cases := []struct {
		cfg  *config.Config
		role string
		ok   bool
	}{
		{faynoSync, keystore.RoleRoot, true},
		{faynoSync, keystore.RoleTimestamp, true},
		{faynoSync, keystore.RoleOnline, false},
		{rstuf, keystore.RoleRoot, true},
		{rstuf, keystore.RoleOnline, true},
		{rstuf, keystore.RoleTimestamp, false},
		{rstuf, keystore.RoleSnapshot, false},
		{rstuf, keystore.RoleTargets, false},
	}
	for _, c := range cases {
		err := checkRotateRole(c.cfg, c.role)
		if (err == nil) != c.ok {
			t.Fatalf("server %s, role %s: err %v", c.cfg.Server, c.role, err)
		}
	}
}

func TestKeystoreCannotMoveBetweenServers(t *testing.T) {
	rstuf := &config.Config{Server: config.ServerRSTUF}

	if err := checkStoreServer(rstuf, &keystore.Store{}); err == nil {
		t.Fatal("a faynoSync keystore (no server recorded) was accepted for RSTUF")
	}
	if err := checkStoreServer(rstuf, &keystore.Store{Server: config.ServerRSTUF}); err != nil {
		t.Fatal(err)
	}
	if err := checkStoreServer(&config.Config{Server: config.ServerFaynoSync}, &keystore.Store{}); err != nil {
		t.Fatalf("keystores from before profiles must keep working: %v", err)
	}
}

func TestRootOutputsTakeEachServersShape(t *testing.T) {
	root := canonical.Doc{"signed": canonical.Doc{"_type": "root"}}

	faynoSync := &config.Config{Server: config.ServerFaynoSync}
	if got := rootSubmission(faynoSync, root); got["signed"] == nil {
		t.Fatalf("faynoSync takes root bare, got %v", got)
	}
	if got := rootSignature(faynoSync, "k", "s"); got["keyid"] != "k" || got["sig"] != "s" {
		t.Fatalf("faynoSync signature %v", got)
	}

	rstuf := &config.Config{Server: config.ServerRSTUF}
	meta, err := canonical.Object(rootSubmission(rstuf, root), "metadata")
	if err != nil || meta["root"] == nil {
		t.Fatalf("RSTUF wants {metadata: {root}}, got %v", rootSubmission(rstuf, root))
	}
	sig := rootSignature(rstuf, "k", "s")
	inner, err := canonical.Object(sig, "signature")
	if err != nil || sig["role"] != "root" || inner["keyid"] != "k" {
		t.Fatalf("RSTUF wants {role, signature}, got %v", sig)
	}
}

func TestRSTUFMetadataLivesAtTheBaseURL(t *testing.T) {
	got, err := repoMetadataURL(&config.Config{Server: config.ServerRSTUF, MetadataURL: "http://localhost:8080"})
	if err != nil || got != "http://localhost:8080" {
		t.Fatalf("got %q, %v", got, err)
	}
	got, err = repoMetadataURL(&config.Config{Server: config.ServerFaynoSync, MetadataURL: "http://cdn", Admin: "admin", App: "demo"})
	if err != nil || !strings.HasSuffix(strings.TrimSuffix(got, "/"), "/admin/demo") {
		t.Fatalf("got %q, %v", got, err)
	}
}

// An RSTUF root update is wrapped like a bootstrap payload but has a trusted
// predecessor; checking it against itself would accept a root nobody trusted.
func TestVerifyTellsRSTUFRootUpdateFromBootstrap(t *testing.T) {
	update := canonical.Doc{"metadata": canonical.Doc{"root": canonical.Doc{"signed": canonical.Doc{"_type": "root", "version": 2}}}}

	if _, ok := bootstrapRoot(update); ok {
		t.Fatal("a root update was taken for a bootstrap payload")
	}
	parts := documentsToVerify(update)
	if len(parts) != 1 || parts[0].role != "root" || parts[0].doc["signed"] == nil {
		t.Fatalf("got %+v", parts)
	}
}

func rstufDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{Server: config.ServerRSTUF, MetadataURL: "http://localhost:8080", APIURL: "http://localhost", KeyType: "ed25519", Dir: dir}
	if err := cfg.Save(); err != nil {
		t.Fatal(err)
	}
	prev := flagDir
	flagDir = dir
	t.Cleanup(func() { flagDir = prev })
	t.Setenv(passphraseEnv, "test-only")
	return dir
}

func runBootstrap(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := bootstrapGenerateCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestRSTUFBootstrapGeneratesOneOnlineKeyAndVerifies(t *testing.T) {
	dir := rstufDir(t)

	out, err := runBootstrap(t, "--bins", "16")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "http://localhost/api/v1/bootstrap/") {
		t.Fatalf("no RSTUF submit step:\n%s", out)
	}

	store, err := keystore.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if store.Server != config.ServerRSTUF {
		t.Fatalf("keystore records server %q", store.Server)
	}
	online := store.Active(keystore.RoleOnline)
	if len(online) != 1 || len(store.Active(keystore.RoleRoot)) != 2 {
		t.Fatalf("got %d online and %d root keys", len(online), len(store.Active(keystore.RoleRoot)))
	}
	for _, role := range []string{keystore.RoleTimestamp, keystore.RoleSnapshot, keystore.RoleTargets, keystore.RoleDelegated} {
		if n := len(store.Active(role)); n != 0 {
			t.Fatalf("%d %s key(s) generated, RSTUF signs it with the online key", n, role)
		}
	}

	exported, err := os.ReadDir(filepath.Join(dir, "out", "online-keys"))
	if err != nil || len(exported) != 1 || exported[0].Name() != online[0].KeyID {
		t.Fatalf("out/online-keys must hold exactly the online key under its ID, got %v (%v)", exported, err)
	}

	verifyOut, err := verifyIn(t, dir)
	if err != nil {
		t.Fatalf("%v\n%s", err, verifyOut)
	}
}

func TestRSTUFBootstrapRefusesFaynoSyncFlags(t *testing.T) {
	dir := rstufDir(t)

	if _, err := runBootstrap(t, "--role", "custom"); err == nil {
		t.Fatal("--role was silently ignored")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "keys", "root")); len(entries) != 0 {
		t.Fatal("a rejected run left key files behind")
	}
}

func TestRSTUFBootstrapRejectsBadBinsBeforeGeneratingKeys(t *testing.T) {
	dir := rstufDir(t)

	if _, err := runBootstrap(t, "--bins", "100"); err == nil {
		t.Fatal("100 bins accepted")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "keys", "root")); len(entries) != 0 {
		t.Fatal("a rejected run left key files behind")
	}
}

func kmsPublicKey(t *testing.T) (string, *keys.Key) {
	t.Helper()
	k, err := keys.Generate("ecdsa")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "online.pub.pem")
	if err := os.WriteFile(path, []byte(k.Public), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, k
}

func TestExternalOnlineKeyFlags(t *testing.T) {
	pub, _ := kmsPublicKey(t)
	rstuf := &config.Config{Server: config.ServerRSTUF}

	cases := []struct {
		name     string
		cfg      *config.Config
		uri, pem string
		ok       bool
	}{
		{"neither", rstuf, "", "", true},
		{"both", rstuf, "awskms:alias/tuf-online", pub, true},
		{"uri without public key", rstuf, "awskms:alias/tuf-online", "", false},
		{"public key without uri", rstuf, "", pub, false},
		{"fn is tuf-kms's own", rstuf, "fn:abc", pub, false},
		{"not a uri", rstuf, "alias/tuf-online", pub, false},
		{"faynoSync cannot use it", &config.Config{Server: config.ServerFaynoSync}, "awskms:alias/tuf-online", pub, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := loadExternalOnlineKey(c.cfg, c.uri, c.pem)
			if (err == nil) != c.ok {
				t.Fatalf("err %v", err)
			}
		})
	}
}

func TestRSTUFBootstrapWithAKMSOnlineKey(t *testing.T) {
	dir := rstufDir(t)
	pub, kmsKey := kmsPublicKey(t)

	out, err := runBootstrap(t, "--bins", "16", "--online-key-uri", "awskms:alias/tuf-online", "--online-public-key", pub)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "Copy ") || !strings.Contains(out, "signs through awskms:alias/tuf-online") {
		t.Fatalf("the steps still ask to copy a key file:\n%s", out)
	}

	store, err := keystore.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	online := store.Active(keystore.RoleOnline)
	if len(online) != 1 || online[0].KeyID != kmsKey.ID || online[0].URI != "awskms:alias/tuf-online" || online[0].File != "" {
		t.Fatalf("online entry %+v", online)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "keys", "online")); len(entries) != 0 {
		t.Fatal("a key file was generated for a KMS key")
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, "out", "online-keys")); len(entries) != 0 {
		t.Fatal("out/online-keys holds something to copy for a KMS key")
	}

	root, err := canonical.DecodeFile(filepath.Join(dir, "trust", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	keyDocs, _ := canonical.Object(root["signed"].(canonical.Doc), "keys")
	doc, _ := canonical.Object(keyDocs, kmsKey.ID)
	if uri, _ := canonical.String(doc, "x-rstuf-online-key-uri"); uri != "awskms:alias/tuf-online" {
		t.Fatalf("root names the KMS key as %q", uri)
	}

	if verifyOut, err := verifyIn(t, dir); err != nil {
		t.Fatalf("%v\n%s", err, verifyOut)
	}
}

// A retired KMS key can still sign; deleting a file that never existed does
// nothing about it.
func TestFetchAsksToDisableRetiredKMSKeys(t *testing.T) {
	var out bytes.Buffer
	printServerCleanup(&out, []keystore.Entry{
		{KeyID: "file-key", Role: keystore.RoleOnline, File: "keys/online/file-key"},
		{KeyID: "kms-key", Role: keystore.RoleOnline, URI: "awskms:alias/old"},
		{KeyID: "root-key", Role: keystore.RoleRoot},
	}, "RSTUF worker")

	got := out.String()
	for _, want := range []string{"ONLINE_KEY_DIR", "file-key", "Disable these keys in their KMS", "awskms:alias/old"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "root-key") {
		t.Fatalf("root keys never sit on the server:\n%s", got)
	}
}
