// Package config defines stakeout's configuration schema and loads it from
// YAML, applying defaults and validating eagerly (all rules, joined errors).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level, fully-defaulted, validated configuration. Its
// exported fields (including time.Duration) are the API other packages
// consume; see SPEC.md §3.1.
type Config struct {
	ListenAddr       string      `yaml:"listen_addr"`
	AllowNonLoopback bool        `yaml:"allow_non_loopback"`
	DataDir          string      `yaml:"data_dir"`
	LogLevel         string      `yaml:"log_level"`
	Probes           Probes      `yaml:"probes"`
	WAN              WAN         `yaml:"wan"`
	Incidents        Incidents   `yaml:"incidents"`
	Diagnostics      Diagnostics `yaml:"diagnostics"`
	Retention        Retention   `yaml:"retention"`
}

type Probes struct {
	Gateway GatewayProbe  `yaml:"gateway"`
	ICMP    []ICMPTarget  `yaml:"icmp"`
	TCP     []TCPTarget   `yaml:"tcp"`
	DNS     DNSProbe      `yaml:"dns"`
	HTTPS   []HTTPSTarget `yaml:"https"`
}

type GatewayProbe struct {
	Enabled  bool          `yaml:"enabled"`
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
}

type ICMPTarget struct {
	Name     string        `yaml:"name"`
	Address  string        `yaml:"address"`
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
}

type TCPTarget struct {
	Name     string        `yaml:"name"`
	Address  string        `yaml:"address"`
	Interval time.Duration `yaml:"interval"`
	Timeout  time.Duration `yaml:"timeout"`
}

type DNSProbe struct {
	QueryName  string        `yaml:"query_name"`
	QueryTypes []string      `yaml:"query_types"`
	Interval   time.Duration `yaml:"interval"`
	Timeout    time.Duration `yaml:"timeout"`
	Resolvers  []DNSResolver `yaml:"resolvers"`
}

type DNSResolver struct {
	Name    string `yaml:"name"`
	Address string `yaml:"address"`
	Group   string `yaml:"group"`
}

type HTTPSTarget struct {
	Name         string        `yaml:"name"`
	URL          string        `yaml:"url"`
	ExpectStatus int           `yaml:"expect_status"`
	Interval     time.Duration `yaml:"interval"`
	Timeout      time.Duration `yaml:"timeout"`
}

type WAN struct {
	CapacityMbps float64 `yaml:"capacity_mbps"`
	PublicIPURL  string  `yaml:"public_ip_url"`
}

type Incidents struct {
	EvaluationInterval time.Duration `yaml:"evaluation_interval"`
	OpenAfterEvals     int           `yaml:"open_after_evals"`
	CloseAfter         time.Duration `yaml:"close_after"`
	WindowSize         time.Duration `yaml:"window_size"`
	DegradedLossRatio  float64       `yaml:"degraded_loss_ratio"`
	IncidentLossRatio  float64       `yaml:"incident_loss_ratio"`
	ElevatedRTT        time.Duration `yaml:"elevated_rtt"`
	CongestionUtil     float64       `yaml:"congestion_util"`
}

type Diagnostics struct {
	Enabled        bool          `yaml:"enabled"`
	MTRTarget      string        `yaml:"mtr_target"`
	MaxPerIncident int           `yaml:"max_per_incident"`
	Timeout        time.Duration `yaml:"timeout"`
	MaxOutputKB    int           `yaml:"max_output_kb"`
}

type Retention struct {
	MaxAgeDays int `yaml:"max_age_days"`
	MaxTotalMB int `yaml:"max_total_mb"`
}

// duration is a YAML-decodable stand-in for time.Duration (yaml.v3 does not
// natively parse duration strings like "5s"). It exists only in the raw
// decode tree below; every exported Config type keeps plain time.Duration
// fields, per SPEC §3.1, for downstream packages to consume directly.
//
// Pointers are used for fields whose default is not the zero value (or where
// zero is itself a meaningful explicit value, e.g. Diagnostics.MaxPerIncident
// or the two Enabled flags) so defaulting can tell "absent" from "explicit".
type duration time.Duration

func (d *duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return fmt.Errorf("must be a duration string (e.g. \"5s\"): %w", err)
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = duration(parsed)
	return nil
}

// The raw* types mirror their exported counterparts field-for-field (same
// yaml tags) but use `duration`/pointer types so decoding can distinguish an
// absent field from an explicit zero value. None of them implement
// yaml.Unmarshaler themselves, which matters: yaml.v3's KnownFields(true)
// strictness is carried by the single Decoder across ordinary nested struct
// fields, but is NOT inherited across a Node.Decode call made from inside a
// custom UnmarshalYAML (each such call gets a fresh, non-strict decoder). By
// keeping `duration` as the only Unmarshaler — a scalar leaf with no nested
// keys of its own — unknown-key detection stays intact for every struct in
// this tree.
type rawConfig struct {
	ListenAddr       string         `yaml:"listen_addr"`
	AllowNonLoopback bool           `yaml:"allow_non_loopback"`
	DataDir          string         `yaml:"data_dir"`
	LogLevel         string         `yaml:"log_level"`
	Probes           rawProbes      `yaml:"probes"`
	WAN              WAN            `yaml:"wan"`
	Incidents        rawIncidents   `yaml:"incidents"`
	Diagnostics      rawDiagnostics `yaml:"diagnostics"`
	Retention        Retention      `yaml:"retention"`
}

type rawProbes struct {
	Gateway rawGatewayProbe  `yaml:"gateway"`
	ICMP    []rawICMPTarget  `yaml:"icmp"`
	TCP     []rawTCPTarget   `yaml:"tcp"`
	DNS     rawDNSProbe      `yaml:"dns"`
	HTTPS   []rawHTTPSTarget `yaml:"https"`
}

type rawGatewayProbe struct {
	Enabled  *bool     `yaml:"enabled"`
	Interval *duration `yaml:"interval"`
	Timeout  *duration `yaml:"timeout"`
}

type rawICMPTarget struct {
	Name     string    `yaml:"name"`
	Address  string    `yaml:"address"`
	Interval *duration `yaml:"interval"`
	Timeout  *duration `yaml:"timeout"`
}

type rawTCPTarget struct {
	Name     string    `yaml:"name"`
	Address  string    `yaml:"address"`
	Interval *duration `yaml:"interval"`
	Timeout  *duration `yaml:"timeout"`
}

type rawDNSProbe struct {
	QueryName  string        `yaml:"query_name"`
	QueryTypes []string      `yaml:"query_types"`
	Interval   *duration     `yaml:"interval"`
	Timeout    *duration     `yaml:"timeout"`
	Resolvers  []DNSResolver `yaml:"resolvers"`
}

type rawHTTPSTarget struct {
	Name         string    `yaml:"name"`
	URL          string    `yaml:"url"`
	ExpectStatus int       `yaml:"expect_status"`
	Interval     *duration `yaml:"interval"`
	Timeout      *duration `yaml:"timeout"`
}

type rawIncidents struct {
	EvaluationInterval *duration `yaml:"evaluation_interval"`
	OpenAfterEvals     int       `yaml:"open_after_evals"`
	CloseAfter         *duration `yaml:"close_after"`
	WindowSize         *duration `yaml:"window_size"`
	DegradedLossRatio  float64   `yaml:"degraded_loss_ratio"`
	IncidentLossRatio  float64   `yaml:"incident_loss_ratio"`
	ElevatedRTT        *duration `yaml:"elevated_rtt"`
	CongestionUtil     float64   `yaml:"congestion_util"`
}

type rawDiagnostics struct {
	Enabled        *bool     `yaml:"enabled"`
	MTRTarget      string    `yaml:"mtr_target"`
	MaxPerIncident *int      `yaml:"max_per_incident"`
	Timeout        *duration `yaml:"timeout"`
	MaxOutputKB    int       `yaml:"max_output_kb"`
}

// Load reads, defaults, and validates the config at path. All validation
// errors are joined and reported together (errors.Join), each prefixed with
// its YAML path, e.g. `probes.icmp[1].address: not an IPv4 literal`.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	var raw rawConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing %s: %w", path, err)
	}

	cfg := defaultAndConvert(raw)

	if err := validate(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// defaultAndConvert converts the raw decode tree into the exported Config,
// applying every default from SPEC §3.1.
func defaultAndConvert(raw rawConfig) Config {
	cfg := Config{
		ListenAddr:       raw.ListenAddr,
		AllowNonLoopback: raw.AllowNonLoopback,
		DataDir:          raw.DataDir,
		LogLevel:         raw.LogLevel,
		WAN:              raw.WAN,
		Retention:        raw.Retention,
		Probes: Probes{
			Gateway: defaultGateway(raw.Probes.Gateway),
			DNS:     defaultDNS(raw.Probes.DNS),
		},
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:9099"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "/data"
	}
	if cfg.LogLevel == "" {
		cfg.LogLevel = "info"
	}

	for _, t := range raw.Probes.ICMP {
		cfg.Probes.ICMP = append(cfg.Probes.ICMP, defaultICMP(t))
	}
	for _, t := range raw.Probes.TCP {
		cfg.Probes.TCP = append(cfg.Probes.TCP, defaultTCP(t))
	}
	for _, t := range raw.Probes.HTTPS {
		cfg.Probes.HTTPS = append(cfg.Probes.HTTPS, defaultHTTPS(t))
	}

	cfg.Incidents = defaultIncidents(raw.Incidents)
	cfg.Diagnostics = defaultDiagnostics(raw.Diagnostics)

	if cfg.Retention.MaxAgeDays == 0 {
		cfg.Retention.MaxAgeDays = 180
	}
	if cfg.Retention.MaxTotalMB == 0 {
		cfg.Retention.MaxTotalMB = 512
	}

	return cfg
}

func defaultGateway(r rawGatewayProbe) GatewayProbe {
	g := GatewayProbe{
		Enabled:  true,
		Interval: 5 * time.Second,
		Timeout:  2 * time.Second,
	}
	if r.Enabled != nil {
		g.Enabled = *r.Enabled
	}
	if r.Interval != nil {
		g.Interval = time.Duration(*r.Interval)
	}
	if r.Timeout != nil {
		g.Timeout = time.Duration(*r.Timeout)
	}
	return g
}

func defaultICMP(r rawICMPTarget) ICMPTarget {
	t := ICMPTarget{
		Name:     r.Name,
		Address:  r.Address,
		Interval: 5 * time.Second,
		Timeout:  2 * time.Second,
	}
	if r.Interval != nil {
		t.Interval = time.Duration(*r.Interval)
	}
	if r.Timeout != nil {
		t.Timeout = time.Duration(*r.Timeout)
	}
	return t
}

func defaultTCP(r rawTCPTarget) TCPTarget {
	t := TCPTarget{
		Name:     r.Name,
		Address:  r.Address,
		Interval: 15 * time.Second,
		Timeout:  5 * time.Second,
	}
	if r.Interval != nil {
		t.Interval = time.Duration(*r.Interval)
	}
	if r.Timeout != nil {
		t.Timeout = time.Duration(*r.Timeout)
	}
	return t
}

func defaultDNS(r rawDNSProbe) DNSProbe {
	d := DNSProbe{
		QueryName:  r.QueryName,
		QueryTypes: r.QueryTypes,
		Interval:   10 * time.Second,
		Timeout:    3 * time.Second,
		Resolvers:  r.Resolvers,
	}
	if d.QueryName == "" {
		d.QueryName = "example.com."
	} else if !strings.HasSuffix(d.QueryName, ".") {
		d.QueryName += "."
	}
	if len(d.QueryTypes) == 0 {
		d.QueryTypes = []string{"A"}
	}
	if r.Interval != nil {
		d.Interval = time.Duration(*r.Interval)
	}
	if r.Timeout != nil {
		d.Timeout = time.Duration(*r.Timeout)
	}
	return d
}

func defaultHTTPS(r rawHTTPSTarget) HTTPSTarget {
	t := HTTPSTarget{
		Name:         r.Name,
		URL:          r.URL,
		ExpectStatus: r.ExpectStatus,
		Interval:     15 * time.Second,
		Timeout:      5 * time.Second,
	}
	if t.ExpectStatus == 0 {
		t.ExpectStatus = 204
	}
	if r.Interval != nil {
		t.Interval = time.Duration(*r.Interval)
	}
	if r.Timeout != nil {
		t.Timeout = time.Duration(*r.Timeout)
	}
	return t
}

func defaultIncidents(r rawIncidents) Incidents {
	i := Incidents{
		EvaluationInterval: 5 * time.Second,
		OpenAfterEvals:     r.OpenAfterEvals,
		CloseAfter:         120 * time.Second,
		WindowSize:         60 * time.Second,
		DegradedLossRatio:  r.DegradedLossRatio,
		IncidentLossRatio:  r.IncidentLossRatio,
		ElevatedRTT:        150 * time.Millisecond,
		CongestionUtil:     r.CongestionUtil,
	}
	if i.OpenAfterEvals == 0 {
		i.OpenAfterEvals = 3
	}
	if i.DegradedLossRatio == 0 {
		i.DegradedLossRatio = 0.05
	}
	if i.IncidentLossRatio == 0 {
		i.IncidentLossRatio = 0.40
	}
	if i.CongestionUtil == 0 {
		i.CongestionUtil = 0.70
	}
	if r.EvaluationInterval != nil {
		i.EvaluationInterval = time.Duration(*r.EvaluationInterval)
	}
	if r.CloseAfter != nil {
		i.CloseAfter = time.Duration(*r.CloseAfter)
	}
	if r.WindowSize != nil {
		i.WindowSize = time.Duration(*r.WindowSize)
	}
	if r.ElevatedRTT != nil {
		i.ElevatedRTT = time.Duration(*r.ElevatedRTT)
	}
	return i
}

func defaultDiagnostics(r rawDiagnostics) Diagnostics {
	d := Diagnostics{
		Enabled:        true,
		MTRTarget:      r.MTRTarget,
		MaxPerIncident: 3,
		Timeout:        60 * time.Second,
		MaxOutputKB:    r.MaxOutputKB,
	}
	if r.Enabled != nil {
		d.Enabled = *r.Enabled
	}
	if d.MTRTarget == "" {
		d.MTRTarget = "1.1.1.1"
	}
	if r.MaxPerIncident != nil {
		d.MaxPerIncident = *r.MaxPerIncident
	}
	if r.Timeout != nil {
		d.Timeout = time.Duration(*r.Timeout)
	}
	if d.MaxOutputKB == 0 {
		d.MaxOutputKB = 256
	}
	return d
}
