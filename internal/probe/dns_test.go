package probe

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/mr-karan/stakeout/internal/config"
)

// newTestDNSServer starts a UDP and a TCP miekg/dns server on the same
// loopback port (as a real resolver would), both driven by handler, so
// truncation->TCP-retry behavior can be exercised against a single address.
func newTestDNSServer(t *testing.T, handler dns.HandlerFunc) (address string, shutdown func()) {
	t.Helper()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port

	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if err != nil {
		udpConn.Close()
		t.Fatalf("ListenTCP: %v", err)
	}

	udpSrv := &dns.Server{PacketConn: udpConn, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}

	go udpSrv.ActivateAndServe()
	go tcpSrv.ActivateAndServe()

	return fmt.Sprintf("127.0.0.1:%d", port), func() {
		_ = udpSrv.Shutdown()
		_ = tcpSrv.Shutdown()
	}
}

func answer(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	if rcode == dns.RcodeSuccess && len(r.Question) == 1 && r.Question[0].Qtype == dns.TypeA {
		rr, _ := dns.NewRR(r.Question[0].Name + " 60 IN A 127.0.0.1")
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func TestDNS_NOERROR(t *testing.T) {
	addr, shutdown := newTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(answer(r, dns.RcodeSuccess))
	})
	defer shutdown()

	p, err := NewDNS(config.DNSResolver{Name: "resolver", Address: addr, Group: "public"},
		"example.com.", []string{"A"}, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("NewDNS: %v", err)
	}

	res := p.Probe(context.Background())
	if !res.Success {
		t.Fatalf("expected success, got ErrClass=%q Meta=%+v", res.ErrClass, res.Meta)
	}
	if res.Target != "resolver" {
		t.Errorf("Target = %q, want %q", res.Target, "resolver")
	}
	if res.Meta["rcode"] != "NOERROR" {
		t.Errorf("Meta[rcode] = %q, want NOERROR", res.Meta["rcode"])
	}
	if res.Meta["group"] != "public" {
		t.Errorf("Meta[group] = %q, want public", res.Meta["group"])
	}
	if _, ok := res.Fields["duration_seconds"]; !ok {
		t.Errorf("missing Fields[duration_seconds]")
	}
}

func TestDNS_SERVFAIL(t *testing.T) {
	addr, shutdown := newTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(answer(r, dns.RcodeServerFailure))
	})
	defer shutdown()

	p, err := NewDNS(config.DNSResolver{Name: "resolver", Address: addr, Group: "public"},
		"example.com.", []string{"A"}, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("NewDNS: %v", err)
	}

	res := p.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrRcode {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrRcode)
	}
	if res.Meta["rcode"] != "SERVFAIL" {
		t.Errorf("Meta[rcode] = %q, want SERVFAIL", res.Meta["rcode"])
	}
}

func TestDNS_TruncationRetriesOverTCP(t *testing.T) {
	addr, shutdown := newTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		if _, isTCP := w.LocalAddr().(*net.TCPAddr); isTCP {
			_ = w.WriteMsg(answer(r, dns.RcodeSuccess))
			return
		}
		// UDP: signal truncation with no answer; client must retry over TCP.
		m := answer(r, dns.RcodeSuccess)
		m.Truncated = true
		m.Answer = nil
		_ = w.WriteMsg(m)
	})
	defer shutdown()

	p, err := NewDNS(config.DNSResolver{Name: "resolver", Address: addr, Group: "public"},
		"example.com.", []string{"A"}, 5*time.Second, time.Second)
	if err != nil {
		t.Fatalf("NewDNS: %v", err)
	}

	res := p.Probe(context.Background())
	if !res.Success {
		t.Fatalf("expected success after TCP retry, got ErrClass=%q Meta=%+v", res.ErrClass, res.Meta)
	}
	if res.Meta["rcode"] != "NOERROR" {
		t.Errorf("Meta[rcode] = %q, want NOERROR", res.Meta["rcode"])
	}
}

func TestDNS_Timeout(t *testing.T) {
	addr, shutdown := newTestDNSServer(t, func(w dns.ResponseWriter, r *dns.Msg) {
		// Never respond.
	})
	defer shutdown()

	p, err := NewDNS(config.DNSResolver{Name: "resolver", Address: addr, Group: "public"},
		"example.com.", []string{"A"}, 5*time.Second, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("NewDNS: %v", err)
	}

	res := p.Probe(context.Background())
	if res.Success {
		t.Fatal("expected failure")
	}
	if res.ErrClass != ErrTimeout {
		t.Errorf("ErrClass = %q, want %q", res.ErrClass, ErrTimeout)
	}
	if res.Meta["rcode"] != "TIMEOUT" {
		t.Errorf("Meta[rcode] = %q, want TIMEOUT", res.Meta["rcode"])
	}
}

func TestNewDNS_RejectsUnsupportedQueryType(t *testing.T) {
	if _, err := NewDNS(config.DNSResolver{Name: "resolver", Address: "127.0.0.1:53", Group: "public"},
		"example.com.", []string{"MX"}, time.Second, time.Second); err == nil {
		t.Fatal("expected error for unsupported query type")
	}
}
