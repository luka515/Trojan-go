package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/test/util"
	"github.com/p4gefau1t/trojan-go/tunnel/freedom"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
)

var (
	rsa2048Cert string
	rsa2048Key  string
	eccCert     string
	eccKey      string
)

func mustGenerateTestCert(useECDSA bool) (string, string) {
	serial, err := crand.Int(crand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	var pub any
	var priv any
	var keyPEM []byte
	if useECDSA {
		k, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
		if err != nil {
			panic(err)
		}
		pub, priv = &k.PublicKey, k
		derKey, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			panic(err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: derKey})
	} else {
		k, err := rsa.GenerateKey(crand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		pub, priv = &k.PublicKey, k
		derKey, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			panic(err)
		}
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: derKey})
	}
	derCert, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		panic(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derCert})
	return string(certPEM), string(keyPEM)
}

func init() {
	rsa2048Cert, rsa2048Key = mustGenerateTestCert(false)
	eccCert, eccKey = mustGenerateTestCert(true)
}

func runTLSHandshakeAndEchoCheck(t *testing.T, serverCfg, clientCfg *Config) {
	t.Helper()
	sctx := config.WithConfig(context.Background(), Name, serverCfg)
	cctx := config.WithConfig(context.Background(), Name, clientCfg)

	port := common.PickPort("tcp", "127.0.0.1")
	transportConfig := &transport.Config{
		LocalHost:  "127.0.0.1",
		LocalPort:  port,
		RemoteHost: "127.0.0.1",
		RemotePort: port,
	}
	ctx := config.WithConfig(context.Background(), transport.Name, transportConfig)
	ctx = config.WithConfig(ctx, freedom.Name, &freedom.Config{})

	tcpClient, err := transport.NewClient(ctx, nil)
	common.Must(err)
	tcpServer, err := transport.NewServer(ctx, nil)
	common.Must(err)

	s, err := NewServer(sctx, tcpServer)
	common.Must(err)
	defer s.Close()

	c, err := NewClient(cctx, tcpClient)
	common.Must(err)
	defer c.Close()

	var conn2 net.Conn
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var acceptErr error
		conn2, acceptErr = s.AcceptConn(nil)
		common.Must(acceptErr)
	}()

	conn1, dialErr := c.DialConn(nil, nil)
	common.Must(dialErr)
	defer conn1.Close()

	common.Must2(conn1.Write([]byte("12345678\r\n")))
	wg.Wait()
	defer conn2.Close()

	var buf [10]byte
	common.Must2(io.ReadFull(conn2, buf[:]))
	if !util.CheckConn(conn1, conn2) {
		t.Fail()
	}
}

func TestDefaultTLSRSA2048(t *testing.T) {
	_ = os.WriteFile("server-rsa2048.crt", []byte(rsa2048Cert), 0o600)
	_ = os.WriteFile("server-rsa2048.key", []byte(rsa2048Key), 0o600)
	runTLSHandshakeAndEchoCheck(t,
		&Config{
			TLS: TLSConfig{
				VerifyHostName: true,
				CertCheckRate:  1,
				KeyPath:        "server-rsa2048.key",
				CertPath:       "server-rsa2048.crt",
			},
		},
		&Config{
			TLS: TLSConfig{
				Verify:      false,
				SNI:         "localhost",
				Fingerprint: "",
			},
		},
	)
}

func TestDefaultTLSECC(t *testing.T) {
	_ = os.WriteFile("server-ecc.crt", []byte(eccCert), 0o600)
	_ = os.WriteFile("server-ecc.key", []byte(eccKey), 0o600)
	runTLSHandshakeAndEchoCheck(t,
		&Config{
			TLS: TLSConfig{
				VerifyHostName: true,
				CertCheckRate:  1,
				KeyPath:        "server-ecc.key",
				CertPath:       "server-ecc.crt",
			},
		},
		&Config{
			TLS: TLSConfig{
				Verify:      false,
				SNI:         "localhost",
				Fingerprint: "",
			},
		},
	)
}

func TestUTLSRSA2048(t *testing.T) {
	_ = os.WriteFile("server-rsa2048.crt", []byte(rsa2048Cert), 0o600)
	_ = os.WriteFile("server-rsa2048.key", []byte(rsa2048Key), 0o600)
	for _, fp := range []string{"chrome", "firefox", "ios"} {
		runTLSHandshakeAndEchoCheck(t,
			&Config{
				TLS: TLSConfig{
					CertCheckRate: 1,
					KeyPath:       "server-rsa2048.key",
					CertPath:      "server-rsa2048.crt",
				},
			},
			&Config{
				TLS: TLSConfig{
					Verify:      false,
					SNI:         "localhost",
					Fingerprint: fp,
				},
			},
		)
	}
}

func TestUTLSECC(t *testing.T) {
	_ = os.WriteFile("server-ecc.crt", []byte(eccCert), 0o600)
	_ = os.WriteFile("server-ecc.key", []byte(eccKey), 0o600)
	for _, fp := range []string{"chrome", "firefox", "ios"} {
		runTLSHandshakeAndEchoCheck(t,
			&Config{
				TLS: TLSConfig{
					CertCheckRate: 1,
					KeyPath:       "server-ecc.key",
					CertPath:      "server-ecc.crt",
				},
			},
			&Config{
				TLS: TLSConfig{
					Verify:      false,
					SNI:         "localhost",
					Fingerprint: fp,
				},
			},
		)
	}
}

func TestMatch(t *testing.T) {
	if !isDomainNameMatched("*.google.com", "www.google.com") {
		t.Fail()
	}
	if isDomainNameMatched("*.google.com", "google.com") {
		t.Fail()
	}
	if !isDomainNameMatched("localhost", "localhost") {
		t.Fail()
	}
}

func TestSNIGuardRejectsEmptyAndMismatchedSNI(t *testing.T) {
	_ = os.WriteFile("server-ecc.crt", []byte(eccCert), 0o600)
	_ = os.WriteFile("server-ecc.key", []byte(eccKey), 0o600)

	if isDomainNameMatched("", "") {
		t.Fatal("empty pattern and empty domain must not match")
	}
	if !isDomainNameMatched("LOCALHOST.", "LocalHost") {
		t.Fatal("expected case-insensitive and trailing-dot normalized SNI match")
	}

	port := common.PickPort("tcp", "127.0.0.1")
	tctx := config.WithConfig(context.Background(), transport.Name, &transport.Config{
		LocalHost: "127.0.0.1",
		LocalPort: port,
	})
	tcpServer, err := transport.NewServer(tctx, nil)
	common.Must(err)
	defer tcpServer.Close()

	sctx := config.WithConfig(context.Background(), Name, &Config{
		TLS: TLSConfig{
			VerifyHostName: true,
			SNI:            "localhost",
			KeyPath:        "server-ecc.key",
			CertPath:       "server-ecc.crt",
		},
	})
	s, err := NewServer(sctx, tcpServer)
	common.Must(err)
	defer s.Close()

	rawNoSNI, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	common.Must(err)
	defer rawNoSNI.Close()
	noSNIClient := tls.Client(rawNoSNI, &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         "",
	})
	if err := noSNIClient.Handshake(); err == nil {
		t.Fatal("expected TLS handshake without SNI (IP scan) to be rejected")
	}
}
