package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/tls/fingerprint"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
)

// Client is a tls client
type Client struct {
	verify           bool
	sni              string
	ca               *x509.CertPool
	cipher           []uint16
	sessionTicket    bool
	reuseSession     bool
	fingerprint      string
	helloID          utls.ClientHelloID
	handshakeTimeout time.Duration
	keyLogger        io.WriteCloser
	underlay         tunnel.Client
}

func (c *Client) Close() error {
	if c.keyLogger != nil {
		c.keyLogger.Close()
	}
	return c.underlay.Close()
}

func (c *Client) DialPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	panic("not supported")
}

func (c *Client) DialConn(_ *tunnel.Address, overlay tunnel.Tunnel) (tunnel.Conn, error) {
	conn, err := c.underlay.DialConn(nil, &Tunnel{})
	if err != nil {
		return nil, common.NewError("tls failed to dial conn").Base(err)
	}

	if c.handshakeTimeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(c.handshakeTimeout))
	}

	if c.fingerprint != "" {
		// utls fingerprint
		tlsConn := utls.UClient(conn, &utls.Config{
			RootCAs:            c.ca,
			ServerName:         c.sni,
			InsecureSkipVerify: !c.verify,
			KeyLogWriter:       c.keyLogger,
		}, c.helloID)
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			return nil, common.NewError("tls failed to handshake with remote server").Base(err)
		}
		_ = conn.SetDeadline(time.Time{})
		return &transport.Conn{
			Conn: tlsConn,
		}, nil
	}
	// golang default tls library
	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:             tls.VersionTLS12,
		InsecureSkipVerify:     !c.verify,
		ServerName:             c.sni,
		RootCAs:                c.ca,
		KeyLogWriter:           c.keyLogger,
		CipherSuites:           c.cipher,
		SessionTicketsDisabled: !c.sessionTicket,
	})
	err = tlsConn.Handshake()
	if err != nil {
		conn.Close()
		return nil, common.NewError("tls failed to handshake with remote server").Base(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return &transport.Conn{
		Conn: tlsConn,
	}, nil
}

func parseFingerprint(fp string) (utls.ClientHelloID, error) {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto, nil
	case "chrome":
		return utls.HelloChrome_Auto, nil
	case "ios":
		return utls.HelloIOS_Auto, nil
	case "safari":
		return utls.HelloSafari_Auto, nil
	case "edge":
		return utls.HelloEdge_Auto, nil
	case "android":
		return utls.HelloAndroid_11_OkHttp, nil
	case "360":
		return utls.Hello360_Auto, nil
	case "qq":
		return utls.HelloQQ_Auto, nil
	case "randomized", "random":
		return utls.HelloRandomized, nil
	case "randomizedalpn":
		return utls.HelloRandomizedALPN, nil
	case "randomizednoalpn":
		return utls.HelloRandomizedNoALPN, nil
	default:
		return utls.ClientHelloID{}, common.NewError("invalid fingerprint " + fp)
	}
}

// NewClient creates a tls client
func NewClient(ctx context.Context, underlay tunnel.Client) (*Client, error) {
	cfg := config.FromContext(ctx, Name).(*Config)

	helloID := utls.ClientHelloID{}
	if cfg.TLS.Fingerprint != "" {
		var err error
		helloID, err = parseFingerprint(cfg.TLS.Fingerprint)
		if err != nil {
			return nil, err
		}
		log.Info("tls fingerprint", cfg.TLS.Fingerprint, "applied")
	}

	if cfg.TLS.SNI == "" {
		cfg.TLS.SNI = cfg.RemoteHost
		log.Warn("tls sni is unspecified")
	}

	handshakeTimeout := defaultTLSHandshakeTimeout
	if cfg.TLS.HandshakeTimeout > 0 {
		handshakeTimeout = time.Duration(cfg.TLS.HandshakeTimeout) * time.Second
	}

	client := &Client{
		underlay:         underlay,
		verify:           cfg.TLS.Verify,
		sni:              cfg.TLS.SNI,
		cipher:           fingerprint.ParseCipher(strings.Split(cfg.TLS.Cipher, ":")),
		sessionTicket:    cfg.TLS.ReuseSession,
		fingerprint:      cfg.TLS.Fingerprint,
		helloID:          helloID,
		handshakeTimeout: handshakeTimeout,
	}

	if cfg.TLS.CertPath != "" {
		caCertByte, err := os.ReadFile(cfg.TLS.CertPath)
		if err != nil {
			return nil, common.NewError("failed to load cert file").Base(err)
		}
		client.ca = x509.NewCertPool()
		ok := client.ca.AppendCertsFromPEM(caCertByte)
		if !ok {
			log.Warn("invalid cert list")
		}
		log.Info("using custom cert")

		// print cert info
		pemCerts := caCertByte
		for len(pemCerts) > 0 {
			var block *pem.Block
			block, pemCerts = pem.Decode(pemCerts)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				continue
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				continue
			}
			log.Trace("issuer:", cert.Issuer, "subject:", cert.Subject)
		}
	}

	if cfg.TLS.CertPath == "" {
		log.Info("cert is unspecified, using default ca list")
	}

	log.Debug("tls client created")
	return client, nil
}
