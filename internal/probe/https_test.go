package probe

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/mr-karan/stakeout/internal/config"
)

// init makes httptest.NewTLSServer's certificate verifiable by our prober's
// unmodified, verify-on-by-default transport, hermetically and
// cross-platform. httptest always signs with the SAME fixed embedded test
// certificate (net/http/internal/testcert) regardless of how many servers
// are started, so trusting it once here covers every httptest.NewTLSServer
// used across this file's tests. We deliberately do NOT weaken the
// prober's TLS verification (no InsecureSkipVerify anywhere) — instead we
// give the process's x509 verifier one extra trusted root via the stdlib's
// own sanctioned test hook (crypto/x509.SetFallbackRoots), which is exactly
// how the standard library's own x509 tests do this. SetFallbackRoots may
// only be called once per process, hence doing it here rather than per-test.
func init() {
	if err := os.Setenv("GODEBUG", "x509usefallbackroots=1"); err != nil {
		panic(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	x509.SetFallbackRoots(pool)
}

func TestNewHTTPS_RejectsNonHTTPS(t *testing.T) {
	_, err := NewHTTPS(config.HTTPSTarget{Name: "bad", URL: "http://example.com", ExpectStatus: 200})
	if err == nil {
		t.Fatal("expected error for non-https URL")
	}
}

func TestHTTPS_ExpectedStatus(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != userAgent {
			t.Errorf("User-Agent = %q, want %q", got, userAgent)
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()

	p, err := NewHTTPS(config.HTTPSTarget{Name: "target", URL: srv.URL, ExpectStatus: 204, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewHTTPS: %v", err)
	}

	res := p.Probe(context.Background())
	if !res.Success {
		t.Fatalf("expected success, got ErrClass=%q Meta=%+v", res.ErrClass, res.Meta)
	}
	if res.Meta["status"] != "204" {
		t.Errorf("Meta[status] = %q, want %q", res.Meta["status"], "204")
	}
	for _, k := range []string{"dns_seconds", "connect_seconds", "tls_seconds", "ttfb_seconds", "total_seconds"} {
		if _, ok := res.Fields[k]; !ok {
			t.Errorf("missing Fields[%s]", k)
		}
	}
	if res.Fields["tls_seconds"] <= 0 {
		t.Errorf("tls_seconds = %v, want > 0 (TLS handshake should have been traced)", res.Fields["tls_seconds"])
	}
}

func TestHTTPS_WrongStatus(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer srv.Close()

	p, err := NewHTTPS(config.HTTPSTarget{Name: "target", URL: srv.URL, ExpectStatus: 204, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("NewHTTPS: %v", err)
	}

	res := p.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrBadStatus {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrBadStatus)
	}
	if res.Meta["status"] != "200" {
		t.Errorf("Meta[status] = %q, want %q", res.Meta["status"], "200")
	}
}

func TestHTTPS_TLSFailure(t *testing.T) {
	// A plain HTTP (no TLS) listener addressed with an https:// URL: the
	// client's TLS handshake fails against the raw HTTP bytes the server
	// speaks back.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte("not tls"))
		}))
	}()

	p, err := NewHTTPS(config.HTTPSTarget{
		Name:         "target",
		URL:          "https://" + ln.Addr().String() + "/",
		ExpectStatus: 200,
		Timeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewHTTPS: %v", err)
	}

	res := p.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrTLS {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrTLS)
	}
	if res.Meta["status"] != "000" {
		t.Errorf("Meta[status] = %q, want %q", res.Meta["status"], "000")
	}
}
