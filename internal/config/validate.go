package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

const (
	minInterval = 1 * time.Second
	maxInterval = 10 * time.Minute
)

// errCollector accumulates YAML-path-prefixed validation errors.
type errCollector struct {
	errs []error
}

func (c *errCollector) add(path, format string, args ...any) {
	c.errs = append(c.errs, fmt.Errorf("%s: %s", path, fmt.Sprintf(format, args...)))
}

func (c *errCollector) join() error {
	return errors.Join(c.errs...)
}

// validate runs every rule in SPEC §3.2 eagerly and returns all failures
// joined together (nil if the config is valid).
func validate(cfg *Config) error {
	c := &errCollector{}

	validateListenAddr(c, cfg.ListenAddr, cfg.AllowNonLoopback)

	if cfg.DataDir == "" || !filepath.IsAbs(cfg.DataDir) {
		c.add("data_dir", "must be a non-empty absolute path, got %q", cfg.DataDir)
	}

	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		c.add("log_level", "must be one of debug|info|warn|error, got %q", cfg.LogLevel)
	}

	sharedNames := map[string]string{} // name -> family, for ICMP+TCP+HTTPS cross-uniqueness

	validateGateway(c, cfg.Probes.Gateway)
	validateICMP(c, cfg.Probes.ICMP, sharedNames)
	validateTCP(c, cfg.Probes.TCP, sharedNames)
	validateDNS(c, cfg.Probes.DNS)
	validateHTTPS(c, cfg.Probes.HTTPS, sharedNames)

	validateWAN(c, cfg.WAN)

	maxProbeInterval := largestProbeInterval(cfg)
	validateIncidents(c, cfg.Incidents, maxProbeInterval)

	validateDiagnostics(c, cfg.Diagnostics)
	validateRetention(c, cfg.Retention)

	return c.join()
}

// validateListenAddr enforces the loopback-only default. Loopback stays the
// safe path always; a non-loopback bind is only accepted when the operator
// has explicitly opted in via allow_non_loopback (main logs a startup WARN
// in that case — there is no authentication on /metrics or /api/v1/status).
func validateListenAddr(c *errCollector, addr string, allowNonLoopback bool) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		c.add("listen_addr", "must be host:port, got %q: %v", addr, err)
		return
	}
	if host == "localhost" {
		return
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		c.add("listen_addr", "host %q must be a loopback IP literal or \"localhost\"", host)
		return
	}
	if !ip.IsLoopback() && !allowNonLoopback {
		c.add("listen_addr", "must bind to a loopback address, got %q (set allow_non_loopback: true to override)", host)
	}
}

func validateInterval(c *errCollector, path string, d time.Duration) {
	if d < minInterval || d > maxInterval {
		c.add(path, "must be within [1s, 10m], got %s", d)
	}
}

func validateTimeout(c *errCollector, path string, timeout, interval time.Duration) {
	if timeout <= 0 {
		c.add(path, "must be > 0, got %s", timeout)
		return
	}
	if timeout >= interval {
		c.add(path, "must be less than its interval (%s), got %s", interval, timeout)
	}
}

func validateGateway(c *errCollector, g GatewayProbe) {
	validateInterval(c, "probes.gateway.interval", g.Interval)
	validateTimeout(c, "probes.gateway.timeout", g.Timeout, g.Interval)
}

func validateName(c *errCollector, path, name string) {
	if !nameRE.MatchString(name) {
		c.add(path, "name %q must match ^[a-z0-9][a-z0-9-]{0,31}$", name)
	}
}

func validateICMP(c *errCollector, targets []ICMPTarget, shared map[string]string) {
	if len(targets) < 2 {
		c.add("probes.icmp", "at least 2 targets required, got %d", len(targets))
	}
	seenNames := map[string]bool{}
	seenAddrs := map[string]bool{}
	for i, t := range targets {
		path := fmt.Sprintf("probes.icmp[%d]", i)
		validateName(c, path+".name", t.Name)
		if seenNames[t.Name] {
			c.add(path+".name", "duplicate name %q within icmp", t.Name)
		}
		seenNames[t.Name] = true
		if fam, ok := shared[t.Name]; ok {
			c.add(path+".name", "name %q already used by %s target", t.Name, fam)
		} else {
			shared[t.Name] = "icmp"
		}

		ip, err := netip.ParseAddr(t.Address)
		if err != nil || !ip.Is4() {
			c.add(path+".address", "not an IPv4 literal: %q", t.Address)
		} else {
			if seenAddrs[t.Address] {
				c.add(path+".address", "duplicate address %q within icmp", t.Address)
			}
			seenAddrs[t.Address] = true
		}

		validateInterval(c, path+".interval", t.Interval)
		validateTimeout(c, path+".timeout", t.Timeout, t.Interval)
	}
}

func validateHostPort(addr string) (port int, err error) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, err
	}
	port, err = strconv.Atoi(portStr)
	if err != nil {
		return 0, fmt.Errorf("port %q is not numeric", portStr)
	}
	if port < 1 || port > 65535 {
		return 0, fmt.Errorf("port %d out of range 1-65535", port)
	}
	return port, nil
}

func validateTCP(c *errCollector, targets []TCPTarget, shared map[string]string) {
	seenNames := map[string]bool{}
	for i, t := range targets {
		path := fmt.Sprintf("probes.tcp[%d]", i)
		validateName(c, path+".name", t.Name)
		if seenNames[t.Name] {
			c.add(path+".name", "duplicate name %q within tcp", t.Name)
		}
		seenNames[t.Name] = true
		if fam, ok := shared[t.Name]; ok {
			c.add(path+".name", "name %q already used by %s target", t.Name, fam)
		} else {
			shared[t.Name] = "tcp"
		}

		if _, err := validateHostPort(t.Address); err != nil {
			c.add(path+".address", "must be host:port with numeric port 1-65535: %v", err)
		}

		validateInterval(c, path+".interval", t.Interval)
		validateTimeout(c, path+".timeout", t.Timeout, t.Interval)
	}
}

func validateDNS(c *errCollector, d DNSProbe) {
	if len(d.Resolvers) < 1 {
		c.add("probes.dns.resolvers", "at least 1 resolver required")
	}

	hasPublic := false
	seenNames := map[string]bool{}
	for i, r := range d.Resolvers {
		path := fmt.Sprintf("probes.dns.resolvers[%d]", i)
		validateName(c, path+".name", r.Name)
		if seenNames[r.Name] {
			c.add(path+".name", "duplicate name %q within dns resolvers", r.Name)
		}
		seenNames[r.Name] = true

		if _, err := validateHostPort(r.Address); err != nil {
			c.add(path+".address", "must be host:port with numeric port 1-65535: %v", err)
		}

		switch r.Group {
		case "local", "public":
			if r.Group == "public" {
				hasPublic = true
			}
		default:
			c.add(path+".group", `must be "local" or "public", got %q`, r.Group)
		}
	}
	if len(d.Resolvers) >= 1 && !hasPublic {
		c.add("probes.dns.resolvers", "at least 1 resolver with group=public required")
	}

	if !isValidFQDN(d.QueryName) {
		c.add("probes.dns.query_name", "not a valid FQDN: %q", d.QueryName)
	}

	if len(d.QueryTypes) == 0 {
		c.add("probes.dns.query_types", "must be non-empty")
	}
	for i, qt := range d.QueryTypes {
		if qt != "A" && qt != "AAAA" {
			c.add(fmt.Sprintf("probes.dns.query_types[%d]", i), `must be "A" or "AAAA", got %q`, qt)
		}
	}

	validateInterval(c, "probes.dns.interval", d.Interval)
	validateTimeout(c, "probes.dns.timeout", d.Timeout, d.Interval)
}

var fqdnLabelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func isValidFQDN(name string) bool {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return false
	}
	for _, label := range strings.Split(trimmed, ".") {
		if !fqdnLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

func validateHTTPS(c *errCollector, targets []HTTPSTarget, shared map[string]string) {
	if len(targets) < 2 {
		c.add("probes.https", "at least 2 targets required, got %d", len(targets))
	}
	seenNames := map[string]bool{}
	for i, t := range targets {
		path := fmt.Sprintf("probes.https[%d]", i)
		validateName(c, path+".name", t.Name)
		if seenNames[t.Name] {
			c.add(path+".name", "duplicate name %q within https", t.Name)
		}
		seenNames[t.Name] = true
		if fam, ok := shared[t.Name]; ok {
			c.add(path+".name", "name %q already used by %s target", t.Name, fam)
		} else {
			shared[t.Name] = "https"
		}

		u, err := url.Parse(t.URL)
		switch {
		case err != nil:
			c.add(path+".url", "does not parse: %v", err)
		case u.Scheme != "https":
			c.add(path+".url", "scheme must be https, got %q", u.Scheme)
		case u.User != nil:
			c.add(path+".url", "must not contain userinfo")
		case u.Host == "":
			c.add(path+".url", "must have a host")
		}

		if t.ExpectStatus < 100 || t.ExpectStatus > 599 {
			c.add(path+".expect_status", "must be in 100-599, got %d", t.ExpectStatus)
		}

		validateInterval(c, path+".interval", t.Interval)
		validateTimeout(c, path+".timeout", t.Timeout, t.Interval)
	}
}

func validateWAN(c *errCollector, w WAN) {
	if w.PublicIPURL == "" {
		return
	}
	u, err := url.Parse(w.PublicIPURL)
	if err != nil || u.Scheme != "https" {
		c.add("wan.public_ip_url", "must be empty or an https URL, got %q", w.PublicIPURL)
	}
}

func largestProbeInterval(cfg *Config) time.Duration {
	largest := cfg.Probes.Gateway.Interval
	for _, t := range cfg.Probes.ICMP {
		if t.Interval > largest {
			largest = t.Interval
		}
	}
	for _, t := range cfg.Probes.TCP {
		if t.Interval > largest {
			largest = t.Interval
		}
	}
	if cfg.Probes.DNS.Interval > largest {
		largest = cfg.Probes.DNS.Interval
	}
	for _, t := range cfg.Probes.HTTPS {
		if t.Interval > largest {
			largest = t.Interval
		}
	}
	return largest
}

func validateIncidents(c *errCollector, i Incidents, maxProbeInterval time.Duration) {
	validateInterval(c, "incidents.evaluation_interval", i.EvaluationInterval)

	if i.OpenAfterEvals < 1 {
		c.add("incidents.open_after_evals", "must be >= 1, got %d", i.OpenAfterEvals)
	}
	if i.CloseAfter < i.EvaluationInterval {
		c.add("incidents.close_after", "must be >= evaluation_interval (%s), got %s", i.EvaluationInterval, i.CloseAfter)
	}

	for path, ratio := range map[string]float64{
		"incidents.degraded_loss_ratio": i.DegradedLossRatio,
		"incidents.incident_loss_ratio": i.IncidentLossRatio,
		"incidents.congestion_util":     i.CongestionUtil,
	} {
		if ratio <= 0 || ratio > 1 {
			c.add(path, "must be in (0, 1], got %v", ratio)
		}
	}
	if i.DegradedLossRatio >= i.IncidentLossRatio {
		c.add("incidents.degraded_loss_ratio", "must be < incident_loss_ratio (%v), got %v", i.IncidentLossRatio, i.DegradedLossRatio)
	}

	if i.WindowSize < 2*maxProbeInterval {
		c.add("incidents.window_size", "must be >= 2x the largest probe interval (%s), got %s", 2*maxProbeInterval, i.WindowSize)
	}
}

func validateDiagnostics(c *errCollector, d Diagnostics) {
	ip, err := netip.ParseAddr(d.MTRTarget)
	if err != nil || !ip.Is4() {
		c.add("diagnostics.mtr_target", "not an IPv4 literal: %q", d.MTRTarget)
	}
	if d.MaxPerIncident < 0 || d.MaxPerIncident > 10 {
		c.add("diagnostics.max_per_incident", "must be in 0-10, got %d", d.MaxPerIncident)
	}
}

func validateRetention(c *errCollector, r Retention) {
	if r.MaxAgeDays < 1 {
		c.add("retention.max_age_days", "must be >= 1, got %d", r.MaxAgeDays)
	}
	if r.MaxTotalMB < 16 {
		c.add("retention.max_total_mb", "must be >= 16, got %d", r.MaxTotalMB)
	}
}
