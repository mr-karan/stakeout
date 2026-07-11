package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validBase is a minimal config satisfying every §3.2 rule. Tests mutate a
// copy of this YAML to trigger exactly one rejecting case at a time.
const validBase = `
listen_addr: "127.0.0.1:9099"
data_dir: "/data"
log_level: "info"
probes:
  gateway:
    enabled: true
    interval: 5s
    timeout: 2s
  icmp:
    - name: cloudflare
      address: "1.1.1.1"
      interval: 5s
      timeout: 2s
    - name: google
      address: "8.8.8.8"
      interval: 5s
      timeout: 2s
  tcp:
    - name: cloudflare-443
      address: "1.1.1.1:443"
      interval: 15s
      timeout: 5s
    - name: quad9-443
      address: "9.9.9.9:443"
      interval: 15s
      timeout: 5s
  dns:
    query_name: "example.com."
    query_types: ["A", "AAAA"]
    interval: 10s
    timeout: 3s
    resolvers:
      - name: adguard
        address: "192.168.1.1:53"
        group: local
      - name: cloudflare
        address: "1.1.1.1:53"
        group: public
      - name: google
        address: "8.8.8.8:53"
        group: public
  https:
    - name: cloudflare-204
      url: "https://cp.cloudflare.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s
    - name: gstatic
      url: "https://www.gstatic.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s
wan:
  capacity_mbps: 0
  public_ip_url: "https://api.ipify.org"
incidents:
  evaluation_interval: 5s
  open_after_evals: 3
  close_after: 120s
  window_size: 60s
  degraded_loss_ratio: 0.05
  incident_loss_ratio: 0.40
  elevated_rtt: 150ms
  congestion_util: 0.70
diagnostics:
  enabled: true
  mtr_target: "1.1.1.1"
  max_per_incident: 3
  timeout: 60s
  max_output_kb: 256
retention:
  max_age_days: 180
  max_total_mb: 512
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}
	return path
}

func TestLoad_ValidBase(t *testing.T) {
	path := writeConfig(t, validBase)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9099" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	if len(cfg.Probes.ICMP) != 2 {
		t.Errorf("expected 2 ICMP targets, got %d", len(cfg.Probes.ICMP))
	}
}

func TestLoad_Defaults(t *testing.T) {
	minimal := `
probes:
  icmp:
    - name: cloudflare
      address: "1.1.1.1"
    - name: google
      address: "8.8.8.8"
  tcp:
    - name: cloudflare-443
      address: "1.1.1.1:443"
    - name: quad9-443
      address: "9.9.9.9:443"
  dns:
    resolvers:
      - name: cloudflare
        address: "1.1.1.1:53"
        group: public
  https:
    - name: cloudflare-204
      url: "https://cp.cloudflare.com/generate_204"
    - name: gstatic
      url: "https://www.gstatic.com/generate_204"
diagnostics:
  mtr_target: "1.1.1.1"
`
	path := writeConfig(t, minimal)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.ListenAddr != "127.0.0.1:9099" {
		t.Errorf("ListenAddr default = %q", cfg.ListenAddr)
	}
	if cfg.AllowNonLoopback {
		t.Errorf("AllowNonLoopback default should be false")
	}
	if cfg.DataDir != "/data" {
		t.Errorf("DataDir default = %q", cfg.DataDir)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel default = %q", cfg.LogLevel)
	}
	if !cfg.Probes.Gateway.Enabled {
		t.Errorf("Gateway.Enabled default should be true")
	}
	if cfg.Probes.Gateway.Interval.String() != "5s" {
		t.Errorf("Gateway.Interval default = %v", cfg.Probes.Gateway.Interval)
	}
	if cfg.Probes.ICMP[0].Interval.String() != "5s" || cfg.Probes.ICMP[0].Timeout.String() != "2s" {
		t.Errorf("ICMP defaults = %v/%v", cfg.Probes.ICMP[0].Interval, cfg.Probes.ICMP[0].Timeout)
	}
	if cfg.Probes.TCP[0].Interval.String() != "15s" || cfg.Probes.TCP[0].Timeout.String() != "5s" {
		t.Errorf("TCP defaults = %v/%v", cfg.Probes.TCP[0].Interval, cfg.Probes.TCP[0].Timeout)
	}
	if cfg.Probes.DNS.QueryName != "example.com." {
		t.Errorf("DNS.QueryName default = %q", cfg.Probes.DNS.QueryName)
	}
	if len(cfg.Probes.DNS.QueryTypes) != 1 || cfg.Probes.DNS.QueryTypes[0] != "A" {
		t.Errorf("DNS.QueryTypes default = %v", cfg.Probes.DNS.QueryTypes)
	}
	if cfg.Probes.HTTPS[0].ExpectStatus != 204 {
		t.Errorf("HTTPS.ExpectStatus default = %d", cfg.Probes.HTTPS[0].ExpectStatus)
	}
	if cfg.Incidents.OpenAfterEvals != 3 {
		t.Errorf("Incidents.OpenAfterEvals default = %d", cfg.Incidents.OpenAfterEvals)
	}
	if !cfg.Diagnostics.Enabled {
		t.Errorf("Diagnostics.Enabled default should be true")
	}
	if cfg.Diagnostics.MaxPerIncident != 3 {
		t.Errorf("Diagnostics.MaxPerIncident default = %d", cfg.Diagnostics.MaxPerIncident)
	}
	if cfg.Retention.MaxAgeDays != 180 || cfg.Retention.MaxTotalMB != 512 {
		t.Errorf("Retention defaults = %d/%d", cfg.Retention.MaxAgeDays, cfg.Retention.MaxTotalMB)
	}
}

func TestLoad_QueryNameNormalizedToTrailingDot(t *testing.T) {
	yaml := strings.Replace(validBase, `query_name: "example.com."`, `query_name: "example.org"`, 1)
	path := writeConfig(t, yaml)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if cfg.Probes.DNS.QueryName != "example.org." {
		t.Errorf("QueryName not normalized: %q", cfg.Probes.DNS.QueryName)
	}
}

// TestLoad_NonLoopbackListenAddr_RejectedByDefault confirms that
// allow_non_loopback defaults to false and a non-loopback listen_addr is
// still refused (the existing safe-by-default behavior), independent of the
// "listen_addr must be loopback" case in TestLoad_ValidationRules.
func TestLoad_NonLoopbackListenAddr_RejectedByDefault(t *testing.T) {
	yaml := replaceOnce(t, validBase, `listen_addr: "127.0.0.1:9099"`, `listen_addr: "0.0.0.0:9099"`)
	path := writeConfig(t, yaml)
	_, err := Load(path)
	if err == nil {
		t.Fatal("expected Load() to reject non-loopback listen_addr by default, got nil error")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("error %q does not mention loopback", err.Error())
	}
}

// TestLoad_AllowNonLoopback_PermitsNonLoopbackBind confirms that setting
// allow_non_loopback: true lets a non-loopback listen_addr through
// validation.
func TestLoad_AllowNonLoopback_PermitsNonLoopbackBind(t *testing.T) {
	yaml := replaceOnce(t, validBase, `listen_addr: "127.0.0.1:9099"`,
		"listen_addr: \"0.0.0.0:9099\"\nallow_non_loopback: true")
	path := writeConfig(t, yaml)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error with allow_non_loopback: true: %v", err)
	}
	if !cfg.AllowNonLoopback {
		t.Error("AllowNonLoopback = false, want true")
	}
	if cfg.ListenAddr != "0.0.0.0:9099" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
}

func TestLoad_UnknownKeyRejected(t *testing.T) {
	yaml := validBase + "\nbogus_top_level_key: true\n"
	path := writeConfig(t, yaml)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for unknown top-level key, got nil")
	}
}

func TestLoad_UnknownNestedKeyRejected(t *testing.T) {
	yaml := strings.Replace(validBase, "enabled: true\n    interval: 5s\n    timeout: 2s",
		"enabled: true\n    interval: 5s\n    timeout: 2s\n    bogus_field: 1", 1)
	path := writeConfig(t, yaml)
	if _, err := Load(path); err == nil {
		t.Fatal("expected error for unknown nested key, got nil")
	}
}

func TestLoad_MissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "does-not-exist.yaml")); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestLoad_EmptyFileFailsValidation(t *testing.T) {
	path := writeConfig(t, "")
	if _, err := Load(path); err == nil {
		t.Fatal("expected validation error for empty config, got nil")
	}
}

// rejectingCase is one mutation of validBase that must fail Load with a
// specific rule violated. `contains` is matched against the joined error
// string to make sure the right rule fired (not some incidental failure).
type rejectingCase struct {
	name     string
	mutate   func(yaml string) string
	contains string
}

func replaceOnce(t *testing.T, yaml, old, replacement string) string {
	t.Helper()
	if !strings.Contains(yaml, old) {
		t.Fatalf("test fixture bug: %q not found in base YAML", old)
	}
	return strings.Replace(yaml, old, replacement, 1)
}

func TestLoad_ValidationRules(t *testing.T) {
	cases := []rejectingCase{
		{
			name: "name regex rejects uppercase",
			mutate: func(y string) string {
				return replaceOnce(t, y, "name: cloudflare\n      address: \"1.1.1.1\"", "name: Cloudflare\n      address: \"1.1.1.1\"")
			},
			contains: "must match",
		},
		{
			name: "icmp requires at least 2 targets",
			mutate: func(y string) string {
				return replaceOnce(t, y, `  icmp:
    - name: cloudflare
      address: "1.1.1.1"
      interval: 5s
      timeout: 2s
    - name: google
      address: "8.8.8.8"
      interval: 5s
      timeout: 2s`, `  icmp:
    - name: cloudflare
      address: "1.1.1.1"
      interval: 5s
      timeout: 2s`)
			},
			contains: "probes.icmp: at least 2 targets",
		},
		{
			name:     "icmp address must be ipv4 literal",
			mutate:   func(y string) string { return replaceOnce(t, y, `address: "1.1.1.1"`, `address: "not-an-ip"`) },
			contains: "not an IPv4 literal",
		},
		{
			name: "icmp duplicate address rejected",
			mutate: func(y string) string {
				return replaceOnce(t, y, `address: "8.8.8.8"
      interval: 5s
      timeout: 2s`, `address: "1.1.1.1"
      interval: 5s
      timeout: 2s`)
			},
			contains: "duplicate address",
		},
		{
			name:     "tcp address needs port",
			mutate:   func(y string) string { return replaceOnce(t, y, `address: "1.1.1.1:443"`, `address: "1.1.1.1"`) },
			contains: "probes.tcp[0].address",
		},
		{
			name:     "tcp port out of range",
			mutate:   func(y string) string { return replaceOnce(t, y, `address: "1.1.1.1:443"`, `address: "1.1.1.1:99999"`) },
			contains: "probes.tcp[0].address",
		},
		{
			name: "dns requires at least 1 resolver",
			mutate: func(y string) string {
				return replaceOnce(t, y, `  dns:
    query_name: "example.com."
    query_types: ["A", "AAAA"]
    interval: 10s
    timeout: 3s
    resolvers:
      - name: adguard
        address: "192.168.1.1:53"
        group: local
      - name: cloudflare
        address: "1.1.1.1:53"
        group: public
      - name: google
        address: "8.8.8.8:53"
        group: public`, `  dns:
    query_name: "example.com."
    query_types: ["A", "AAAA"]
    interval: 10s
    timeout: 3s
    resolvers: []`)
			},
			contains: "at least 1 resolver required",
		},
		{
			name: "dns requires at least 1 public resolver",
			mutate: func(y string) string {
				return replaceOnce(t, y, "group: public\n      - name: google\n        address: \"8.8.8.8:53\"\n        group: public",
					"group: local\n      - name: google\n        address: \"8.8.8.8:53\"\n        group: local")
			},
			contains: "group=public required",
		},
		{
			name:     "dns resolver group must be local or public",
			mutate:   func(y string) string { return replaceOnce(t, y, "group: local", "group: bogus") },
			contains: `must be "local" or "public"`,
		},
		{
			name: "dns query_name must be valid fqdn",
			mutate: func(y string) string {
				return replaceOnce(t, y, `query_name: "example.com."`, `query_name: "not a domain!"`)
			},
			contains: "not a valid FQDN",
		},
		{
			name:     "dns query_types subset of A/AAAA",
			mutate:   func(y string) string { return replaceOnce(t, y, `query_types: ["A", "AAAA"]`, `query_types: ["MX"]`) },
			contains: `must be "A" or "AAAA"`,
		},
		{
			name: "https requires at least 2 targets",
			mutate: func(y string) string {
				return replaceOnce(t, y, `  https:
    - name: cloudflare-204
      url: "https://cp.cloudflare.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s
    - name: gstatic
      url: "https://www.gstatic.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s`, `  https:
    - name: cloudflare-204
      url: "https://cp.cloudflare.com/generate_204"
      expect_status: 204
      interval: 15s
      timeout: 5s`)
			},
			contains: "probes.https: at least 2 targets",
		},
		{
			name: "https url must be https scheme",
			mutate: func(y string) string {
				return replaceOnce(t, y, `url: "https://cp.cloudflare.com/generate_204"`, `url: "http://cp.cloudflare.com/generate_204"`)
			},
			contains: "scheme must be https",
		},
		{
			name: "https url must not have userinfo",
			mutate: func(y string) string {
				return replaceOnce(t, y, `url: "https://cp.cloudflare.com/generate_204"`, `url: "https://user:pass@cp.cloudflare.com/generate_204"`)
			},
			contains: "must not contain userinfo",
		},
		{
			name: "https expect_status range",
			mutate: func(y string) string {
				return replaceOnce(t, y, "expect_status: 204\n      interval: 15s\n      timeout: 5s\n    - name: gstatic", "expect_status: 700\n      interval: 15s\n      timeout: 5s\n    - name: gstatic")
			},
			contains: "probes.https[0].expect_status",
		},
		{
			name:     "cross-family name uniqueness",
			mutate:   func(y string) string { return replaceOnce(t, y, "name: cloudflare-443", "name: cloudflare") },
			contains: "already used by",
		},
		{
			name: "interval below minimum",
			mutate: func(y string) string {
				return replaceOnce(t, y, "interval: 5s\n      timeout: 2s\n    - name: google", "interval: 500ms\n      timeout: 2s\n    - name: google")
			},
			contains: "must be within [1s, 10m]",
		},
		{
			name: "interval above maximum",
			mutate: func(y string) string {
				return replaceOnce(t, y, "interval: 5s\n      timeout: 2s\n    - name: google", "interval: 11m\n      timeout: 2s\n    - name: google")
			},
			contains: "must be within [1s, 10m]",
		},
		{
			name: "timeout must be less than interval",
			mutate: func(y string) string {
				return replaceOnce(t, y, "interval: 5s\n      timeout: 2s\n    - name: google", "interval: 5s\n      timeout: 5s\n    - name: google")
			},
			contains: "must be less than its interval",
		},
		{
			name: "timeout must be positive",
			mutate: func(y string) string {
				return replaceOnce(t, y, "interval: 5s\n      timeout: 2s\n    - name: google", "interval: 5s\n      timeout: -1s\n    - name: google")
			},
			contains: "must be > 0",
		},
		{
			name:     "open_after_evals must be >= 1",
			mutate:   func(y string) string { return replaceOnce(t, y, "open_after_evals: 3", "open_after_evals: -1") },
			contains: "open_after_evals",
		},
		{
			name:     "close_after must be >= evaluation_interval",
			mutate:   func(y string) string { return replaceOnce(t, y, "close_after: 120s", "close_after: 1s") },
			contains: "close_after",
		},
		{
			name: "degraded_loss_ratio must be < incident_loss_ratio",
			mutate: func(y string) string {
				return replaceOnce(t, y, "degraded_loss_ratio: 0.05", "degraded_loss_ratio: 0.50")
			},
			contains: "degraded_loss_ratio",
		},
		{
			name:     "ratio out of (0,1]",
			mutate:   func(y string) string { return replaceOnce(t, y, "congestion_util: 0.70", "congestion_util: 1.5") },
			contains: "incidents.congestion_util",
		},
		{
			name:     "window_size must be >= 2x largest probe interval",
			mutate:   func(y string) string { return replaceOnce(t, y, "window_size: 60s", "window_size: 1s") },
			contains: "window_size",
		},
		{
			name: "wan.public_ip_url must be https",
			mutate: func(y string) string {
				return replaceOnce(t, y, `public_ip_url: "https://api.ipify.org"`, `public_ip_url: "http://api.ipify.org"`)
			},
			contains: "wan.public_ip_url",
		},
		{
			name:     "diagnostics.mtr_target must be ipv4 literal",
			mutate:   func(y string) string { return replaceOnce(t, y, `mtr_target: "1.1.1.1"`, `mtr_target: "not-an-ip"`) },
			contains: "diagnostics.mtr_target",
		},
		{
			name:     "diagnostics.max_per_incident range",
			mutate:   func(y string) string { return replaceOnce(t, y, "max_per_incident: 3", "max_per_incident: 11") },
			contains: "max_per_incident",
		},
		{
			name:     "retention.max_age_days must be >= 1",
			mutate:   func(y string) string { return replaceOnce(t, y, "max_age_days: 180", "max_age_days: -1") },
			contains: "max_age_days",
		},
		{
			name:     "retention.max_total_mb must be >= 16",
			mutate:   func(y string) string { return replaceOnce(t, y, "max_total_mb: 512", "max_total_mb: 8") },
			contains: "max_total_mb",
		},
		{
			name: "listen_addr must be loopback",
			mutate: func(y string) string {
				return replaceOnce(t, y, `listen_addr: "127.0.0.1:9099"`, `listen_addr: "0.0.0.0:9099"`)
			},
			contains: "loopback",
		},
		{
			name: "listen_addr must be host:port",
			mutate: func(y string) string {
				return replaceOnce(t, y, `listen_addr: "127.0.0.1:9099"`, `listen_addr: "127.0.0.1"`)
			},
			contains: "listen_addr",
		},
		{
			name:     "data_dir must be absolute",
			mutate:   func(y string) string { return replaceOnce(t, y, `data_dir: "/data"`, `data_dir: "relative/path"`) },
			contains: "data_dir",
		},
		{
			name:     "log_level must be known value",
			mutate:   func(y string) string { return replaceOnce(t, y, `log_level: "info"`, `log_level: "verbose"`) },
			contains: "log_level",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := tc.mutate(validBase)
			path := writeConfig(t, yaml)
			_, err := Load(path)
			if err == nil {
				t.Fatalf("expected Load() to fail, got nil error")
			}
			if !strings.Contains(err.Error(), tc.contains) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.contains)
			}
		})
	}
}

// TestLoad_Example loads the repo's config.example.yaml (owned by another
// implementer, written at integration time). Skips cleanly if absent so this
// activates automatically once that file lands.
func TestLoad_Example(t *testing.T) {
	path := filepath.Join("..", "..", "config.example.yaml")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("config.example.yaml not present yet (written by another agent at integration): %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s) failed: %v", path, err)
	}
	if cfg.ListenAddr == "" {
		t.Error("expected non-empty ListenAddr from example config")
	}
}
