package apiclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
)

// Files of the endpoint's certificate folder, a mounted Secret.
const (
	certFile = "tls.crt"
	keyFile  = "tls.key"
	caFile   = "ca.crt"
)

// Gameplane gives each of its parts a certificate that names the part in one
// URI, spiffe://gameplane.internal/ns/<namespace>/part/<role>. This is the
// reading half of Gameplane's pki module, which this repository does not
// import.
const (
	identityScheme = "spiffe"
	identityHost   = "gameplane.internal"
	apiRole        = "api"
	monitoringRole = "monitoring"
)

// partTLS returns the configuration for one new connection to the API of the
// same install: it presents the endpoint's own certificate, trusts the
// install's authority alone and checks that the API answers. The files are read
// each time, so a renewed certificate needs no restart.
func partTLS(dir, serverName string) (*tls.Config, error) {
	cert, roots, err := readPart(dir)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       serverName,
		RootCAs:          roots,
		Certificates:     []tls.Certificate{cert},
		NextProtos:       []string{"h2", "http/1.1"},
		VerifyConnection: isAPI,
	}, nil
}

// MonitoringTLS returns the configuration of the metrics port: it lets in the
// monitoring certificate of the same install only. The files in dir are read
// again for every connection, so a renewed certificate needs no restart.
// onRefused is told about every refused caller, to log and count it.
func MonitoringTLS(dir string, onRefused func(reason, caller string)) (*tls.Config, error) {
	config, err := monitoringTLS(dir, onRefused)
	if err != nil {
		return nil, err
	}
	config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return monitoringTLS(dir, onRefused) }
	return config, nil
}

func monitoringTLS(dir string, onRefused func(reason, caller string)) (*tls.Config, error) {
	cert, roots, err := readPart(dir)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		ClientCAs:              roots,
		ClientAuth:             tls.RequestClientCert,
		NextProtos:             []string{"h2", "http/1.1"},
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			reason, caller := refusal(state.PeerCertificates, roots)
			if reason == "" {
				return nil
			}
			onRefused(reason, caller)
			return fmt.Errorf("the caller %q may not read the metrics: %s", caller, reason)
		},
	}, nil
}

// readPart reads the endpoint's certificate and the authority of its install.
func readPart(dir string) (tls.Certificate, *x509.CertPool, error) {
	files, err := againIfMissing(func() (map[string][]byte, error) { return readPartFiles(dir) })
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert, err := tls.X509KeyPair(files[certFile], files[keyFile])
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("apiclient: load the certificate from %s: %w", dir, err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(files[caFile]) {
		return tls.Certificate{}, nil, fmt.Errorf("apiclient: %s holds no certificate", filepath.Join(dir, caFile))
	}
	return cert, roots, nil
}

func readPartFiles(dir string) (map[string][]byte, error) {
	// Kubernetes swaps the "..data" link when it renews a mounted Secret.
	// Reading behind it keeps the three files from one generation.
	if generation, err := filepath.EvalSymlinks(filepath.Join(dir, "..data")); err == nil {
		dir = generation
	}
	files := map[string][]byte{}
	for _, name := range []string{certFile, keyFile, caFile} {
		data, err := readConfigFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("apiclient: certificate %s: %w", filepath.Join(dir, name), err)
		}
		files[name] = data
	}
	return files, nil
}

// dialPart opens the connection of partTLS.
func dialPart(dir string, dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("apiclient: dial %s: %w", address, err)
		}
		config, err := partTLS(dir, host)
		if err != nil {
			return nil, err
		}
		conn, err := (&tls.Dialer{NetDialer: dialer, Config: config}).DialContext(ctx, network, address)
		if err != nil {
			return nil, fmt.Errorf("apiclient: dial %s: %w", address, err)
		}
		return conn, nil
	}
}

// isAPI refuses a server that is another part than the API. The chain and the
// name of its certificate are already verified here.
func isAPI(state tls.ConnectionState) error {
	if len(state.PeerCertificates) == 0 {
		return errors.New("no server certificate")
	}
	leaf := state.PeerCertificates[0]
	if role := roleOf(leaf); role != apiRole {
		return fmt.Errorf("reached %q (role %q) instead of the API", leaf.Subject.CommonName, role)
	}
	return nil
}

// roleOf returns the role a certificate names, or "".
func roleOf(cert *x509.Certificate) string {
	if len(cert.URIs) != 1 {
		return ""
	}
	uri := cert.URIs[0]
	if uri.Scheme != identityScheme || uri.Host != identityHost || uri.User != nil || uri.RawQuery != "" || uri.Fragment != "" {
		return ""
	}
	path := strings.Split(uri.Path, "/")
	if len(path) != 5 || path[0] != "" || path[1] != "ns" || path[2] == "" || path[3] != "part" {
		return ""
	}
	return path[4]
}
