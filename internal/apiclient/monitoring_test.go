package apiclient

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMonitoringTLSLetsInTheMonitoringCertificateOnly(t *testing.T) {
	ca := newTestCA(t)
	type refused struct{ reason, caller string }
	refusals := make(chan refused, 1)
	config, err := MonitoringTLS(ca.folder(t, identityOf("sftp")), func(reason, caller string) { refusals <- refused{reason, caller} })
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	srv.TLS = config
	srv.StartTLS()
	t.Cleanup(srv.Close)
	address := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	trusted := x509.NewCertPool()
	trusted.AddCert(ca.cert)
	scrape := func(certs ...tls.Certificate) error {
		client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: trusted, Certificates: certs},
		}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	as := func(issuer *testCA, identity string) tls.Certificate {
		dir := issuer.folder(t, identity)
		cert, err := tls.LoadX509KeyPair(filepath.Join(dir, certFile), filepath.Join(dir, keyFile))
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}

	if err := scrape(as(ca, identityOf("monitoring"))); err != nil {
		t.Errorf("the monitoring certificate was refused: %v", err)
	}
	if err := scrape(); err == nil {
		t.Error("a caller without a certificate was let in")
	}
	if got := <-refusals; got != (refused{reason: refusedNoCertificate}) {
		t.Errorf("no certificate: told %+v", got)
	}
	for name, tc := range map[string]struct {
		cert   tls.Certificate
		reason string
	}{
		"another part":    {as(ca, identityOf("web")), refusedRole},
		"no identity":     {as(ca, ""), refusedRole},
		"another install": {as(newTestCA(t), identityOf("monitoring")), refusedUnknownAuthority},
	} {
		if err := scrape(tc.cert); err == nil {
			t.Fatalf("%s was let in", name)
		}
		if got := <-refusals; got.reason != tc.reason || name == "another part" && got.caller != identityOf("web") {
			t.Errorf("%s: told %+v, want the reason %s", name, got, tc.reason)
		}
	}
}

func TestMonitoringTLSNeedsItsFiles(t *testing.T) {
	dir := newTestCA(t).folder(t, identityOf("sftp"))
	config, err := MonitoringTLS(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, caFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := config.GetConfigForClient(nil); err == nil {
		t.Error("a missing authority did not fail the handshake")
	}
	if _, err := MonitoringTLS(dir, nil); err == nil {
		t.Error("a folder without the authority was accepted")
	}
}
