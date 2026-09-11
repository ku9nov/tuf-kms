package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const FileName = "tuf-kms.yaml"

// faynoSync rejects underscores in appName: its Redis keys are joined with "_",
// so "a_b"+"c" and "a"+"b_c" would collide.
var appNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9-]*$`)

var KeyTypes = []string{"ed25519", "rsa", "ecdsa"}

type Config struct {
	App             string   `yaml:"app"`
	Admin           string   `yaml:"admin"`
	MetadataURL     string   `yaml:"metadata_url"`
	KeyType         string   `yaml:"key_type"`
	DelegationPaths []string `yaml:"delegation_paths"`

	Dir string `yaml:"-"`
}

func Load(dir string) (*Config, error) {
	path := filepath.Join(dir, FileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%s not found in %s, run 'tuf-kms init' first", FileName, dir)
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	var c Config
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	c.Dir = dir
	c.applyEnv()

	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyEnv() {
	set := func(dst *string, name string) {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			*dst = v
		}
	}
	set(&c.App, "TUF_KMS_APP")
	set(&c.Admin, "TUF_KMS_ADMIN")
	set(&c.MetadataURL, "TUF_KMS_METADATA_URL")
	set(&c.KeyType, "TUF_KMS_KEY_TYPE")
}

func (c *Config) Validate() error {
	if !appNameRe.MatchString(c.App) {
		return fmt.Errorf("app %q is invalid: only letters, digits and hyphens, must start with a letter or digit", c.App)
	}
	if strings.TrimSpace(c.Admin) == "" {
		return fmt.Errorf("admin is empty")
	}
	if !validKeyType(c.KeyType) {
		return fmt.Errorf("key_type %q is invalid, allowed: %s", c.KeyType, strings.Join(KeyTypes, ", "))
	}
	return nil
}

func validKeyType(t string) bool {
	for _, k := range KeyTypes {
		if k == t {
			return true
		}
	}
	return false
}

func (c *Config) Save() error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	path := filepath.Join(c.Dir, FileName)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

func (c *Config) RootKeysDir() string   { return filepath.Join(c.Dir, "keys", "root") }
func (c *Config) OnlineKeysDir() string { return filepath.Join(c.Dir, "keys", "online") }
func (c *Config) TrustDir() string      { return filepath.Join(c.Dir, "trust") }
func (c *Config) OutDir() string        { return filepath.Join(c.Dir, "out") }

func (c *Config) MakeDirs() error {
	for _, d := range []string{c.RootKeysDir(), c.OnlineKeysDir(), c.TrustDir(), c.OutDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", d, err)
		}
	}
	return nil
}

// Same set the dashboard's generator hardcoded before tuf-kms replaced it.
func DefaultDelegationPaths(app, admin string) []string {
	return []string{
		fmt.Sprintf("%s/%s/*", admin, app),
		fmt.Sprintf("%s-%s/*", app, admin),
		fmt.Sprintf("electron-builder/%s-%s/*", app, admin),
		fmt.Sprintf("squirrel_windows/%s-%s/*", app, admin),
		fmt.Sprintf("velopack/%s/%s/*", admin, app),
	}
}
