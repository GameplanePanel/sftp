package apiclient

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// apiAt serves a login that always fails with 401, with the certificate of
// dir, and returns its address and the roles of its callers.
func apiAt(t *testing.T, dir string) (string, chan string) {
	t.Helper()
	config, err := partTLS(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	roles := make(chan string, 8)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		roles <- roleOf(req.TLS.PeerCertificates[0])
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: config.Certificates,
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: config.RootCAs,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return "https://localhost:" + port, roles
}

func login(t *testing.T, baseURL, dir string) error {
	t.Helper()
	c, err := New(Config{BaseURL: baseURL, PKIDir: dir, ServiceToken: testServiceToken})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Login(context.Background(), LoginRequest{Username: "alice", Password: "pw"})
	return err
}

func TestPKIDirShowsTheEndpointsCertificate(t *testing.T) {
	ca := newTestCA(t)
	address, roles := apiAt(t, ca.folder(t, identityOf("api")))
	if err := login(t, address, ca.folder(t, identityOf("sftp"))); err == nil {
		t.Fatal("the refused login was accepted")
	}
	select {
	case role := <-roles:
		if role != "sftp" {
			t.Errorf("the API saw the role %q, want sftp", role)
		}
	default:
		t.Fatal("the login did not reach the API")
	}
}

func TestPKIDirRefusesAnyOtherServer(t *testing.T) {
	ca := newTestCA(t)
	own := ca.folder(t, identityOf("sftp"))
	for name, dir := range map[string]string{
		"another part":     ca.folder(t, identityOf("web")),
		"part of a server": ca.folder(t, "spiffe://gameplane.internal/ns/games/server/mc/part/api"),
		"no identity":      ca.folder(t, ""),
		"another install":  newTestCA(t).folder(t, identityOf("api")),
	} {
		t.Run(name, func(t *testing.T) {
			address, roles := apiAt(t, dir)
			if err := login(t, address, own); err == nil {
				t.Fatal("no error")
			}
			if len(roles) != 0 {
				t.Fatal("the password was sent to it")
			}
		})
	}
}

func TestPKIDirFollowsARenewedCertificate(t *testing.T) {
	ca, next := newTestCA(t), newTestCA(t)
	own := ca.folder(t, identityOf("sftp"))
	address, roles := apiAt(t, next.folder(t, identityOf("api")))
	c, err := New(Config{BaseURL: address, PKIDir: own, ServiceToken: testServiceToken})
	if err != nil {
		t.Fatal(err)
	}
	attempt := func() { _, _ = c.Login(context.Background(), LoginRequest{Username: "alice", Password: "pw"}) }
	attempt()
	if len(roles) != 0 {
		t.Fatal("the old authority let the new server in")
	}
	renewed := next.folder(t, identityOf("sftp"))
	for _, name := range []string{certFile, keyFile, caFile} {
		data, err := os.ReadFile(filepath.Join(renewed, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(own, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	attempt()
	if len(roles) != 1 {
		t.Fatal("the renewed files are not used without a restart")
	}
}

func TestNewChecksThePKIDir(t *testing.T) {
	const api = "https://gameplane-api.gameplane-system.svc:8443"
	dir := newTestCA(t).folder(t, identityOf("sftp"))
	if _, err := New(Config{BaseURL: api, PKIDir: dir, CAFile: filepath.Join(dir, caFile)}); err == nil {
		t.Error("a CA file next to the install's certificates was accepted")
	}
	for _, name := range []string{caFile, certFile} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{BaseURL: api, PKIDir: dir}); err == nil {
			t.Errorf("a damaged %s was accepted", name)
		}
	}
	if err := os.Remove(filepath.Join(dir, keyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Config{BaseURL: api, PKIDir: dir}); err == nil || !strings.Contains(err.Error(), keyFile) {
		t.Errorf("the message does not name the missing file: %v", err)
	}
}
