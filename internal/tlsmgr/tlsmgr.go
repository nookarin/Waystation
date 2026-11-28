// Package tlsmgr provides HTTPS when no domain is configured (TLS-2): the
// Station creates its own certificate authority and issues a server
// certificate whose subject alternative names include the Station's IP
// addresses, so the Board can be opened at https://192.168.1.10:8443 once the
// CA is trusted. Certificates for real domains (certmagic, TLS-1) come later.
package tlsmgr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	caValidity     = 10 * 365 * 24 * time.Hour
	leafValidity   = 365 * 24 * time.Hour
	renewBefore    = 30 * 24 * time.Hour
	sanRecheckTime = 5 * time.Minute
)

// Local is the Station's local certificate authority and its server certificate.
type Local struct {
	dir   string
	hosts []string // extra DNS names or IPs from configuration
	now   func() time.Time
	ifIPs func() []net.IP

	mu       sync.Mutex
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	caPEM    []byte
	leaf     *tls.Certificate
	leafSANs string
	checked  time.Time
}

// NewLocal loads the CA from dir, creating it (and dir, owner-only) on first
// use. extraHosts are additional names or addresses to put in the certificate,
// for example the Station's public hostname.
func NewLocal(dir string, extraHosts []string) (*Local, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Local{dir: dir, hosts: extraHosts, now: time.Now, ifIPs: interfaceIPs}
	if err := l.loadOrCreateCA(); err != nil {
		return nil, err
	}
	return l, nil
}

func (l *Local) loadOrCreateCA() error {
	certPath, keyPath := filepath.Join(l.dir, "ca.crt"), filepath.Join(l.dir, "ca.key")
	certPEM, cerr := os.ReadFile(certPath)
	keyPEM, kerr := os.ReadFile(keyPath)
	if cerr == nil && kerr == nil {
		cb, _ := pem.Decode(certPEM)
		kb, _ := pem.Decode(keyPEM)
		if cb == nil || kb == nil {
			return errors.New("tls: ca.crt or ca.key is not valid PEM; delete both to create a new CA (devices must then trust it again)")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return fmt.Errorf("tls: parse ca.crt: %w", err)
		}
		key, err := x509.ParseECPrivateKey(kb.Bytes)
		if err != nil {
			return fmt.Errorf("tls: parse ca.key: %w", err)
		}
		l.caCert, l.caKey, l.caPEM = cert, key, certPEM
		return nil
	}
	if !errors.Is(cerr, os.ErrNotExist) && cerr != nil {
		return cerr
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := newSerial()
	if err != nil {
		return err
	}
	now := l.now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Waystation local CA", Organization: []string{"Waystation"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(caValidity),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		return err
	}
	// The CA certificate is public by design: devices download and trust it. Only ca.key is secret (0600 above).
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil { // #nosec G306
		return err
	}
	l.caCert, l.caKey, l.caPEM = cert, key, certPEM
	return nil
}

// CAPEM is the CA certificate in PEM form, for devices to trust.
func (l *Local) CAPEM() []byte { return l.caPEM }

// Fingerprint is the SHA-256 of the CA certificate, as colon-separated upper
// hex. Show it next to the download so people can verify what they install.
func (l *Local) Fingerprint() string {
	sum := sha256.Sum256(l.caCert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	parts := make([]string, 0, 32)
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// TLSConfig returns a server configuration that serves the (auto-renewed,
// auto-updated) leaf certificate.
func (l *Local) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return l.certificate() },
	}
}

// sans computes the names the certificate must cover right now.
func (l *Local) sans() (dns []string, ips []net.IP) {
	dns = []string{"localhost"}
	ips = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	for _, h := range l.hosts {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else if h != "" {
			dns = append(dns, h)
		}
	}
	ips = append(ips, l.ifIPs()...)
	sort.Strings(dns)
	dns = slices.Compact(dns)
	sort.Slice(ips, func(i, j int) bool { return ips[i].String() < ips[j].String() })
	ips = slices.CompactFunc(ips, func(a, b net.IP) bool { return a.Equal(b) })
	return dns, ips
}

func sanKey(dns []string, ips []net.IP) string {
	parts := append([]string{}, dns...)
	for _, ip := range ips {
		parts = append(parts, ip.String())
	}
	return strings.Join(parts, ",")
}

func (l *Local) certificate() (*tls.Certificate, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.leaf != nil && now.Sub(l.checked) < sanRecheckTime && now.Before(l.leaf.Leaf.NotAfter.Add(-renewBefore)) {
		return l.leaf, nil
	}
	dns, ips := l.sans()
	key := sanKey(dns, ips)
	l.checked = now
	if l.leaf != nil && key == l.leafSANs && now.Before(l.leaf.Leaf.NotAfter.Add(-renewBefore)) {
		return l.leaf, nil // names unchanged and not near expiry
	}
	leaf, err := l.issue(dns, ips)
	if err != nil {
		return nil, err
	}
	l.leaf, l.leafSANs = leaf, key
	return leaf, nil
}

func (l *Local) issue(dns []string, ips []net.IP) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := l.now()
	notAfter := now.Add(leafValidity)
	if notAfter.After(l.caCert.NotAfter) {
		notAfter = l.caCert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Waystation", Organization: []string{"Waystation"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, l.caCert, &key.PublicKey, l.caKey)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: parsed}, nil
}

func newSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
}

// interfaceIPs lists the addresses of this host's up, non-loopback interfaces.
func interfaceIPs() []net.IP {
	var out []net.IP
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifc := range ifs {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() && !ipn.IP.IsLoopback() {
				out = append(out, ipn.IP)
			}
		}
	}
	return out
}
