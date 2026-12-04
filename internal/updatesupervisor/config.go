package updatesupervisor

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultCheckInterval = 6 * time.Hour
	defaultHealthTimeout = 30 * time.Second
	defaultStopTimeout   = 15 * time.Second
)

// Config durations are JSON Go-duration strings (for example "6h", "30s",
// "15s"), never ambiguous numeric ticks or seconds.
type Config struct {
	Root          string        `json:"root"`
	Role          string        `json:"role"`
	DataDir       string        `json:"data_dir"`
	PublicKey     string        `json:"public_key"`
	CheckInterval time.Duration `json:"-"`
	HealthTimeout time.Duration `json:"-"`
	StopTimeout   time.Duration `json:"-"`
	ChildUID      int           `json:"child_uid"`
	ChildGID      int           `json:"child_gid"`
	Args          []string      `json:"args"`
}

type configWire struct {
	Root          string   `json:"root"`
	Role          string   `json:"role"`
	DataDir       string   `json:"data_dir"`
	PublicKey     string   `json:"public_key"`
	CheckInterval *string  `json:"check_interval"`
	HealthTimeout *string  `json:"health_timeout"`
	StopTimeout   *string  `json:"stop_timeout"`
	ChildUID      *int     `json:"child_uid"`
	ChildGID      *int     `json:"child_gid"`
	Args          []string `json:"args"`
}

func (c Config) MarshalJSON() ([]byte, error) {
	interval, health, stop := c.CheckInterval, c.HealthTimeout, c.StopTimeout
	if interval == 0 {
		interval = defaultCheckInterval
	}
	if health == 0 {
		health = defaultHealthTimeout
	}
	if stop == 0 {
		stop = defaultStopTimeout
	}
	intervalText, healthText, stopText := interval.String(), health.String(), stop.String()
	return json.Marshal(configWire{
		Root: c.Root, Role: c.Role, DataDir: c.DataDir, PublicKey: c.PublicKey,
		CheckInterval: &intervalText, HealthTimeout: &healthText, StopTimeout: &stopText,
		ChildUID: &c.ChildUID, ChildGID: &c.ChildGID, Args: c.Args,
	})
}

func (c *Config) UnmarshalJSON(raw []byte) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return err
	}
	allowed := map[string]bool{
		"root": true, "role": true, "data_dir": true, "public_key": true,
		"check_interval": true, "health_timeout": true, "stop_timeout": true,
		"child_uid": true, "child_gid": true, "args": true,
	}
	for name, value := range object {
		if !allowed[name] || bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
			return fmt.Errorf("unknown or null config field %q", name)
		}
	}
	var wire configWire
	if err := decodeStrictJSON(raw, &wire); err != nil {
		return err
	}
	interval, health, stop := defaultCheckInterval, defaultHealthTimeout, defaultStopTimeout
	for name, value := range map[string]*struct {
		text *string
		dst  *time.Duration
	}{
		"check_interval": {wire.CheckInterval, &interval},
		"health_timeout": {wire.HealthTimeout, &health},
		"stop_timeout":   {wire.StopTimeout, &stop},
	} {
		if value.text != nil {
			parsed, err := time.ParseDuration(*value.text)
			if err != nil {
				return fmt.Errorf("%s must be a Go duration string: %w", name, err)
			}
			*value.dst = parsed
		}
	}
	if wire.ChildUID == nil || wire.ChildGID == nil {
		return fmt.Errorf("child_uid and child_gid are required")
	}
	*c = Config{
		Root: wire.Root, Role: wire.Role, DataDir: wire.DataDir, PublicKey: wire.PublicKey,
		CheckInterval: interval, HealthTimeout: health, StopTimeout: stop,
		ChildUID: *wire.ChildUID, ChildGID: *wire.ChildGID, Args: append([]string(nil), wire.Args...),
	}
	return nil
}

func LoadConfig(path string) (Config, error) {
	if err := platformConfigFile(path); err != nil {
		return Config{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return Config{}, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 128*1024+1))
	if err != nil {
		return Config{}, err
	}
	if len(raw) > 128*1024 {
		return Config{}, fmt.Errorf("config exceeds 128 KiB")
	}
	var cfg Config
	if err := decodeStrictJSON(raw, &cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	if err := cfg.validateIdentity(osGetuid(), osGetgid()); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func ValidateConfig(cfg Config) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	return cfg.validateIdentity(osGetuid(), osGetgid())
}

func (c Config) key() (ed25519.PublicKey, error) {
	raw, err := base64.RawStdEncoding.Strict().DecodeString(c.PublicKey)
	if err != nil || len(raw) != ed25519.PublicKeySize || len(c.PublicKey) != 43 || base64.RawStdEncoding.EncodeToString(raw) != c.PublicKey {
		return nil, fmt.Errorf("public_key must be canonical unpadded base64 (RawStdEncoding, 43 chars) of a raw %d-byte Ed25519 key", ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

func (c Config) validate() error {
	if c.Role != "manager" && c.Role != "connector" {
		return fmt.Errorf("role must be manager or connector")
	}
	if !filepath.IsAbs(c.Root) || filepath.Clean(c.Root) != c.Root || c.Root == "/" {
		return fmt.Errorf("root must be a clean non-root absolute path")
	}
	if !filepath.IsAbs(c.DataDir) || filepath.Clean(c.DataDir) != c.DataDir || c.DataDir == "/" {
		return fmt.Errorf("data_dir must be a clean non-root absolute path")
	}
	if pathWithin(c.Root, c.DataDir) || pathWithin(c.DataDir, c.Root) {
		return fmt.Errorf("root and data_dir must be completely disjoint")
	}
	if c.CheckInterval < time.Minute {
		return fmt.Errorf("check_interval must be at least 60s")
	}
	if c.HealthTimeout < 100*time.Millisecond || c.HealthTimeout > 10*time.Minute {
		return fmt.Errorf("health_timeout must be between 100ms and 10m")
	}
	if c.StopTimeout <= 0 || c.StopTimeout > 10*time.Minute {
		return fmt.Errorf("stop_timeout must be positive and at most 10m")
	}
	if _, err := c.key(); err != nil {
		return err
	}
	hasDataPlaceholder := false
	for _, arg := range c.Args {
		if strings.Contains(arg, "{data}") {
			hasDataPlaceholder = true
		}
		if strings.ContainsRune(arg, '\x00') {
			return fmt.Errorf("args cannot contain NUL")
		}
		if strings.Contains(arg, "/bin/yunqiao-") {
			return fmt.Errorf("args cannot override the fixed role binary")
		}
		if err := validatePlaceholders(arg); err != nil {
			return err
		}
	}
	if !hasDataPlaceholder {
		return fmt.Errorf("args must pass the external {data} directory explicitly")
	}
	return nil
}

func validatePlaceholders(value string) error {
	for {
		start := strings.IndexByte(value, '{')
		if start < 0 {
			if strings.ContainsRune(value, '}') {
				return fmt.Errorf("unmatched argument placeholder")
			}
			return nil
		}
		end := strings.IndexByte(value[start+1:], '}')
		if end < 0 {
			return fmt.Errorf("unterminated argument placeholder")
		}
		end += start + 1
		placeholder := value[start : end+1]
		if placeholder != "{release}" && placeholder != "{data}" {
			return fmt.Errorf("unsupported argument placeholder %q", placeholder)
		}
		value = value[end+1:]
	}
}

func (c Config) expandedArgs(release string) []string {
	args := make([]string, len(c.Args))
	for i, arg := range c.Args {
		arg = strings.ReplaceAll(arg, "{release}", release)
		args[i] = strings.ReplaceAll(arg, "{data}", c.DataDir)
	}
	return args
}

func pathWithin(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && (relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))))
}

func decodeStrictJSON(raw []byte, destination any) error {
	if err := rejectDuplicateKeys(raw); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}

func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			seen := make(map[string]bool)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := keyToken.(string)
				if !ok {
					return fmt.Errorf("non-string JSON object key")
				}
				if seen[key] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[key] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		case '[':
			for decoder.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = decoder.Token()
			return err
		default:
			return fmt.Errorf("unexpected JSON delimiter %q", delimiter)
		}
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("trailing JSON value")
		}
		return err
	}
	return nil
}
