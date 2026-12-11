package grpcclient

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"oasm-worker/internal/config"
)

// TLSConfig builds the client TLS settings for core-api from the worker's
// tls_* options: a private CA to verify the server against (in place of the
// system pool), a client certificate for mutual TLS, and the name expected on
// the server's certificate. Every option is optional.
func TLSConfig(t config.TLSConfig) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.ServerName}

	if t.CAFile != "" {
		pem, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read tls ca file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls ca file %s holds no PEM certificate", t.CAFile)
		}
		cfg.RootCAs = pool
	}

	if (t.CertFile == "") != (t.KeyFile == "") {
		return nil, fmt.Errorf("tls cert file and key file must be set together")
	}
	if t.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load tls client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

// WithTLSConfig makes NewClient dial core-api over TLS with the worker's
// tls_* options applied (see TLSConfig).
func WithTLSConfig(t config.TLSConfig) (grpc.DialOption, error) {
	cfg, err := TLSConfig(t)
	if err != nil {
		return nil, err
	}
	return grpc.WithTransportCredentials(credentials.NewTLS(cfg)), nil
}
