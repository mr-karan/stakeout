// HTTPS prober (SPEC.md §4.5): a fresh transport per cycle so every probe
// measures a full DNS+TCP+TLS handshake, with httptrace capturing phase
// durations.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"syscall"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
)

// userAgent is sent on every HTTPS probe request. SPEC §4.5 calls for
// "stakeout/<version>"; NewHTTPS's signature is pinned by the spec with no
// version parameter, so we use a fixed literal here rather than threading a
// version through the probe package.
const userAgent = "stakeout"

// maxBodyRead caps how much of the response body we read before discarding
// (SPEC §4.5: at most 1 KiB).
const maxBodyRead = 1024

// HTTPS probes an https:// target with a bare GET, no redirects, no
// keep-alives. See SPEC.md §4.5.
type HTTPS struct {
	name         string
	url          string
	expectStatus int
	interval     time.Duration
	timeout      time.Duration
}

// NewHTTPS builds an HTTPS prober for t. The URL is re-parsed defensively
// (config validation already enforces https-only, no-userinfo) so a bad URL
// fails at construction, not on every cycle.
func NewHTTPS(t config.HTTPSTarget) (*HTTPS, error) {
	u, err := url.Parse(t.URL)
	if err != nil {
		return nil, fmt.Errorf("probe: https %q: parsing url %q: %w", t.Name, t.URL, err)
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("probe: https %q: scheme must be https, got %q", t.Name, u.Scheme)
	}
	return &HTTPS{
		name:         t.Name,
		url:          t.URL,
		expectStatus: t.ExpectStatus,
		interval:     t.Interval,
		timeout:      t.Timeout,
	}, nil
}

func (p *HTTPS) Family() Family          { return FamilyHTTPS }
func (p *HTTPS) Target() string          { return p.name }
func (p *HTTPS) Interval() time.Duration { return p.interval }

// Probe issues one GET against the target, tracing DNS/connect/TLS/TTFB
// phases. Success requires the response status to equal expectStatus.
func (p *HTTPS) Probe(ctx context.Context) Result {
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()

	var tDNSStart, tDNSDone, tConnectStart, tConnectDone, tTLSStart, tTLSDone, tFirstByte time.Time
	trace := &httptrace.ClientTrace{
		DNSStart:             func(httptrace.DNSStartInfo) { tDNSStart = time.Now() },
		DNSDone:              func(httptrace.DNSDoneInfo) { tDNSDone = time.Now() },
		ConnectStart:         func(string, string) { tConnectStart = time.Now() },
		ConnectDone:          func(string, string, error) { tConnectDone = time.Now() },
		TLSHandshakeStart:    func() { tTLSStart = time.Now() },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { tTLSDone = time.Now() },
		GotFirstResponseByte: func() { tFirstByte = time.Now() },
	}
	traceCtx := httptrace.WithClientTrace(ctx, trace)

	status := "000"
	errClass := ErrNone

	req, err := http.NewRequestWithContext(traceCtx, http.MethodGet, p.url, nil)
	if err != nil {
		errClass = ErrOther
	} else {
		req.Header.Set("User-Agent", userAgent)

		transport := &http.Transport{DisableKeepAlives: true}
		client := &http.Client{
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		resp, doErr := client.Do(req)
		if doErr != nil {
			errClass = classifyHTTPSError(doErr)
		} else {
			status = strconv.Itoa(resp.StatusCode)
			_, _ = io.CopyN(io.Discard, resp.Body, maxBodyRead)
			_ = resp.Body.Close()
			if resp.StatusCode != p.expectStatus {
				errClass = ErrBadStatus
			}
		}
	}

	total := time.Since(start)

	return Result{
		Family:   FamilyHTTPS,
		Target:   p.name,
		Time:     start,
		Duration: total,
		Success:  errClass == ErrNone,
		ErrClass: errClass,
		Fields: map[string]float64{
			"dns_seconds":     phaseSeconds(tDNSStart, tDNSDone),
			"connect_seconds": phaseSeconds(tConnectStart, tConnectDone),
			"tls_seconds":     phaseSeconds(tTLSStart, tTLSDone),
			"ttfb_seconds":    phaseSeconds(start, tFirstByte),
			"total_seconds":   total.Seconds(),
		},
		Meta: map[string]string{"status": status},
	}
}

// phaseSeconds returns done-start in seconds, or 0 if either timestamp was
// never recorded (phase not reached).
func phaseSeconds(start, done time.Time) float64 {
	if start.IsZero() || done.IsZero() {
		return 0
	}
	return done.Sub(start).Seconds()
}

// classifyHTTPSError maps a client.Do error to the fixed ErrClass enum per
// SPEC §4.5.
func classifyHTTPSError(err error) string {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}

	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrDNS
	}

	if isTLSError(err) {
		return ErrTLS
	}

	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Timeout() {
			return ErrTimeout
		}
		if errors.Is(opErr.Err, syscall.ECONNREFUSED) {
			return ErrRefused
		}
		if errors.Is(opErr.Err, syscall.EHOSTUNREACH) || errors.Is(opErr.Err, syscall.ENETUNREACH) {
			return ErrUnreachable
		}
	}

	return ErrOther
}

// isTLSError reports whether err is (or wraps) a TLS handshake/verification
// failure, including the case where the server isn't speaking TLS at all
// (net/http detects and special-cases a plaintext-HTTP response to an
// HTTPS client as http.ErrSchemeMismatch rather than a raw
// tls.RecordHeaderError).
func isTLSError(err error) bool {
	if errors.Is(err, http.ErrSchemeMismatch) {
		return true
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return true
	}
	var certVerifyErr *tls.CertificateVerificationError
	if errors.As(err, &certVerifyErr) {
		return true
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return true
	}
	var unknownAuthErr x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthErr) {
		return true
	}
	var certInvalidErr x509.CertificateInvalidError
	if errors.As(err, &certInvalidErr) {
		return true
	}
	return false
}
