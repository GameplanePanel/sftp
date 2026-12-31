package apiclient

import (
	"crypto/x509"
	"errors"
)

// Why a caller was refused: the "reason" label of
// gameplane_tls_refused_callers_total, the same in all parts of Gameplane.
const (
	refusedNoCertificate    = "no_certificate"
	refusedUnknownAuthority = "unknown_authority"
	refusedExpired          = "expired"
	refusedRole             = "role_not_allowed"
)

// refusal checks a caller of the metrics port: its chain, its dates and that
// it is the monitoring of this install. crypto/tls does not verify the chain
// itself there, because it gives no way to count a refusal. An empty reason
// lets the caller in. caller is the name in the certificate and nothing else
// from it; it is not verified for an unknown authority.
func refusal(certs []*x509.Certificate, roots *x509.CertPool) (reason, caller string) {
	if len(certs) == 0 {
		return refusedNoCertificate, ""
	}
	leaf := certs[0]
	caller = leaf.Subject.CommonName
	if len(leaf.URIs) == 1 {
		caller = leaf.URIs[0].String()
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		var invalid x509.CertificateInvalidError
		if errors.As(err, &invalid) && invalid.Reason == x509.Expired {
			return refusedExpired, caller
		}
		return refusedUnknownAuthority, caller
	}
	if roleOf(leaf) != monitoringRole {
		return refusedRole, caller
	}
	return "", caller
}
