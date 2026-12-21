package egress

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

const maxCABundleBytes = 1 << 20

// LoadCAFile reads a PEM bundle of CA certificates and returns the system
// pool plus those certificates. The file must be a regular file of at most
// 1 MiB. Every block must be a CERTIFICATE that parses as an in-date X.509
// v3 CA and does not name a host. Errors do not include file bytes.
func LoadCAFile(path string) (*x509.CertPool, error) {
	certs, err := readCACerts(path)
	if err != nil {
		return nil, err
	}
	return poolWithCerts(certs), nil
}

// UseFallbackRoots installs pool as the process fallback trust store on
// platforms where that pool contains the actual system certificates.
// Darwin, iOS, and Windows keep the platform verifier. On those systems the
// per-client RootCAs pool still carries the bundle, and replacing the
// process roots would drop public CAs. The o2router binary sets
// x509usefallbackroots=1 so a Linux install actually uses this pool.
// A nil pool is ignored.
func UseFallbackRoots(pool *x509.CertPool) error {
	if pool == nil || !processFallback(runtime.GOOS) {
		return nil
	}
	x509.SetFallbackRoots(pool)
	return nil
}

func processFallback(goos string) bool {
	switch goos {
	case "darwin", "ios", "windows":
		return false
	default:
		return true
	}
}

func readCACerts(path string) ([]*x509.Certificate, error) {
	f, err := os.Open(path) //nolint:gosec // operator-configured CA bundle path, opened read-only after size checks
	if err != nil {
		return nil, errors.New("egress: CA bundle could not be opened")
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("egress: CA bundle could not be opened")
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("egress: CA bundle must be a regular file")
	}
	if info.Size() == 0 || info.Size() > maxCABundleBytes {
		return nil, errors.New("egress: CA bundle is empty or larger than 1MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCABundleBytes+1))
	if err != nil {
		return nil, errors.New("egress: CA bundle could not be read")
	}
	if int64(len(raw)) > maxCABundleBytes {
		return nil, errors.New("egress: CA bundle is empty or larger than 1MiB")
	}
	return parseCABundle(raw)
}

func parseCABundle(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, errors.New("egress: CA bundle contains a non-certificate block")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("egress: CA bundle certificate did not parse")
		}
		if err := validateCACert(cert, time.Now()); err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("egress: CA bundle contains no certificates")
	}
	return certs, nil
}

func validateCACert(cert *x509.Certificate, now time.Time) error {
	// Go reports X.509 v3 as Version 3.
	if cert.Version != 3 {
		return fmt.Errorf("egress: certificate %s is not an X.509 v3 CA", cert.Subject)
	}
	if !cert.IsCA || !cert.BasicConstraintsValid {
		return fmt.Errorf("egress: certificate %s is not a CA", cert.Subject)
	}
	if len(cert.DNSNames) > 0 || len(cert.IPAddresses) > 0 {
		return fmt.Errorf("egress: certificate %s names a host", cert.Subject)
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return fmt.Errorf("egress: certificate %s is outside its validity period", cert.Subject)
	}
	return nil
}

func poolWithCerts(certs []*x509.Certificate) *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	for _, cert := range certs {
		pool.AddCert(cert)
	}
	return pool
}
