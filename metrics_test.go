package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestMetricsServerIsPlainOnLoopbackOnly(t *testing.T) {
	reg := prometheus.NewRegistry()
	for addr, ok := range map[string]bool{
		"127.0.0.1:9102": true, "localhost:9102": true, "[::1]:9102": true,
		":9102": false, "0.0.0.0:9102": false, "10.0.0.7:9102": false, "9102": false,
	} {
		server, err := newMetricsServer(addr, "", reg)
		if (err == nil) != ok || ok && server.TLSConfig != nil {
			t.Errorf("%q without a certificate: %v, want ok=%v", addr, err, ok)
		}
	}
	if _, err := newMetricsServer(":9102", t.TempDir(), reg); err == nil {
		t.Error("an empty certificate folder was accepted")
	}
	if server, err := newMetricsServer("", "", reg); server != nil || err != nil {
		t.Errorf("no address: %v, %v, want no server", server, err)
	}
}

func TestMetricsServerServesNothingElse(t *testing.T) {
	server, err := newMetricsServer("127.0.0.1:0", "", prometheus.NewRegistry())
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{"/metrics": http.StatusOK, "/": http.StatusNotFound} {
		answer := httptest.NewRecorder()
		server.Handler.ServeHTTP(answer, httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil))
		if answer.Code != want {
			t.Errorf("%s: %d, want %d", path, answer.Code, want)
		}
	}
}
