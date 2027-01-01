package main

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/GameplanePanel/gameplane/sftp/internal/apiclient"
)

// newMetricsServer builds the listener of /metrics, or returns nil without an
// address. With a certificate folder it is mTLS for the monitoring certificate
// of the same install; without one it only takes a loopback address.
func newMetricsServer(addr, pkiDir string, reg *prometheus.Registry) (*http.Server, error) {
	if addr == "" {
		return nil, nil
	}
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{}))
	server := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: metricsReadHeaderLimit,
		ReadTimeout:       metricsIOLimit,
		WriteTimeout:      metricsIOLimit,
		IdleTimeout:       metricsIOLimit,
	}
	if pkiDir == "" {
		if !loopback(addr) {
			return nil, fmt.Errorf("--metrics-addr %s is not a loopback address: set --metrics-pki-dir to serve metrics over mTLS", addr)
		}
		return server, nil
	}
	refused := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gameplane_tls_refused_callers_total",
		Help: "Callers turned away because of their certificate, by reason.",
	}, []string{"reason"})
	if err := reg.Register(refused); err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	config, err := apiclient.MonitoringTLS(pkiDir, func(reason, caller string) {
		slog.Warn("metrics: caller refused", "caller", caller, "reason", reason)
		refused.WithLabelValues(reason).Inc()
	})
	if err != nil {
		return nil, fmt.Errorf("metrics: %w", err)
	}
	server.TLSConfig = config
	return server, nil
}

func serveMetrics(server *http.Server) error {
	if server.TLSConfig != nil {
		return server.ListenAndServeTLS("", "")
	}
	return server.ListenAndServe()
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && ip.IsLoopback()
}
