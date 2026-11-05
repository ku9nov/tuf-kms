package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigWithoutServerIsFaynoSync(t *testing.T) {
	dir := t.TempDir()
	old := "app: demo\nadmin: admin\nmetadata_url: https://cdn\nkey_type: ed25519\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}

	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server != ServerFaynoSync {
		t.Fatalf("server %q, configs from before profiles are faynoSync", c.Server)
	}
}

func TestValidateDependsOnTheServer(t *testing.T) {
	cases := map[string]struct {
		c    Config
		want string
	}{
		"faynosync without app":  {Config{Server: ServerFaynoSync, Admin: "a", KeyType: "ed25519"}, "--app"},
		"rstuf without api url":  {Config{Server: ServerRSTUF, KeyType: "ed25519"}, "api_url"},
		"unknown server":         {Config{Server: "tuf-on-ci", KeyType: "ed25519"}, "server"},
		"rstuf needs no app":     {Config{Server: ServerRSTUF, APIURL: "http://localhost", KeyType: "ed25519"}, ""},
		"faynosync as it always": {Config{Server: ServerFaynoSync, App: "demo", Admin: "a", KeyType: "ed25519"}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.c.Validate()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error mentioning %q", err, tc.want)
			}
		})
	}
}
