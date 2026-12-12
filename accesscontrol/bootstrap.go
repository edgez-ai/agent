package accesscontrol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func provisionLocalManagement(dir, tokenFile, cert, key string) (string, string, string, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", "", "", err
	}
	if tokenFile == "" {
		tokenFile = filepath.Join(dir, "admin-token")
		if _, err := os.Stat(tokenFile); errors.Is(err, os.ErrNotExist) {
			f, err := os.CreateTemp(dir, ".token-")
			if err != nil {
				return "", "", "", err
			}
			defer os.Remove(f.Name())
			_, writeErr := f.WriteString(randomSecret() + "\n")
			closeErr := f.Close()
			if err = errors.Join(writeErr, closeErr); err != nil {
				return "", "", "", err
			}
			if err = os.Link(f.Name(), tokenFile); err != nil && !errors.Is(err, os.ErrExist) {
				return "", "", "", err
			}
		} else if err != nil {
			return "", "", "", err
		}
	}
	if cert != "" || key != "" {
		return tokenFile, cert, key, nil
	}
	tlsDir := filepath.Join(dir, "tls")
	if _, err := os.Stat(tlsDir); errors.Is(err, os.ErrNotExist) {
		if err = generateLocalTLS(dir, tlsDir); err != nil {
			return "", "", "", err
		}
	} else if err != nil {
		return "", "", "", err
	}
	return tokenFile, filepath.Join(tlsDir, "ui.crt"), filepath.Join(tlsDir, "ui.key"), nil
}

func generateLocalTLS(dir, target string) error {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Edge Agent local management"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:     true, BasicConstraintsValid: true, MaxPathLenZero: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	cert, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &privateKey.PublicKey, privateKey)
	if err != nil {
		return err
	}
	key, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return err
	}
	staging, err := os.MkdirTemp(dir, ".tls-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	if err := os.WriteFile(filepath.Join(staging, "ui.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(staging, "ui.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), 0600); err != nil {
		return err
	}
	if err := os.Rename(staging, target); err != nil {
		if _, statErr := os.Stat(target); statErr != nil {
			return err
		}
	}
	return nil
}
