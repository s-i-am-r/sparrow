package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"time"

	"github.com/creack/pty"
	"github.com/quic-go/quic-go"
)

func main() {
	var (
		addr    = flag.String("addr", ":4242", "listen address")
		certPEM = flag.String("cert", "", "path to TLS cert PEM (optional)")
		keyPEM  = flag.String("key", "", "path to TLS key PEM (optional)")
		shell   = flag.String("shell", "/bin/sh", "shell to run for each session")
	)
	flag.Parse()

	tlsConf, err := buildTLSConfig(*certPEM, *keyPEM)
	if err != nil {
		fatalf("tls config: %v", err)
	}

	listener, err := quic.ListenAddr(*addr, tlsConf, &quic.Config{KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		fatalf("listen: %v", err)
	}
	fmt.Printf("listening on %s\n", *addr)

	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			fatalf("accept conn: %v", err)
		}
		go handleConn(conn, *shell)
	}
}

func handleConn(conn quic.Connection, shell string) {
	defer conn.CloseWithError(0, "bye")

	stream, err := conn.AcceptStream(context.Background())
	if err != nil {
		return
	}
	defer stream.Close()

	cmd := exec.Command(shell)
	ptmx, err := pty.Start(cmd)
	if err != nil {
		_ = stream.Close()
		return
	}
	defer func() {
		_ = ptmx.Close()
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	copyDone := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(ptmx, stream)
		copyDone <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(stream, ptmx)
		copyDone <- struct{}{}
	}()

	<-copyDone
}

func buildTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	if certPath != "" && keyPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, err
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"qrs-1"},
		}, nil
	}

	cert, err := generateSelfSignedCert()
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"qrs-1"},
	}, nil
}

func generateSelfSignedCert() (tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "quic-remoteshell",
		},
		NotBefore: now.Add(-5 * time.Minute),
		NotAfter:  now.Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})

	return tls.X509KeyPair(certPEM, keyPEM)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
