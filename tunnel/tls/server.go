package tls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/tls/fingerprint"
	"github.com/p4gefau1t/trojan-go/tunnel/transport"
	"github.com/p4gefau1t/trojan-go/tunnel/websocket"
)

const defaultTLSHandshakeTimeout = 15 * time.Second

var http1MethodPrefixes = [][]byte{
	[]byte("GET "),
	[]byte("POST"),
	[]byte("HEAD"),
	[]byte("PUT "),
	[]byte("DELE"),
	[]byte("OPTI"),
	[]byte("PATC"),
	[]byte("CONN"),
	[]byte("TRAC"),
}

// Server is a tls server
type Server struct {
	fallbackAddress       *tunnel.Address
	fallbackProxyProtocol bool
	handshakeTimeout      time.Duration
	verifySNI             bool
	sni                   string
	alpn                  []string
	PreferServerCipher    bool
	keyPair               []tls.Certificate
	keyPairLock           sync.RWMutex
	acmeManager           *autocert.Manager
	httpResp              []byte
	cipherSuite           []uint16
	sessionTicket         bool
	curve                 []tls.CurveID
	keyLogger             io.WriteCloser
	connChan              chan tunnel.Conn
	wsChan                chan tunnel.Conn
	redir                 *redirector.Redirector
	ctx                   context.Context
	cancel                context.CancelFunc
	underlay              tunnel.Server
	nextHTTP              atomic.Bool
	portOverrider         map[string]int
}

func (s *Server) Close() error {
	s.cancel()
	if s.keyLogger != nil {
		s.keyLogger.Close()
	}
	return s.underlay.Close()
}

func normalizeDomain(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}

func isDomainNameMatched(pattern string, domainName string) bool {
	pattern = normalizeDomain(pattern)
	domainName = normalizeDomain(domainName)
	if pattern == "" || domainName == "" {
		return false
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[2:]
		if suffix == "" {
			return false
		}
		domainPrefixLen := len(domainName) - len(suffix) - 1
		return strings.HasSuffix(domainName, "."+suffix) && domainPrefixLen > 0 && !strings.Contains(domainName[:domainPrefixLen], ".")
	}
	return pattern == domainName
}

func hasHTTP1MethodPrefix(r io.Reader) bool {
	var buf [4]byte
	readN := 0
	for readN < len(buf) {
		n, err := r.Read(buf[readN : readN+1])
		if n > 0 {
			readN += n
			possible := false
			for _, m := range http1MethodPrefixes {
				if bytes.Equal(buf[:readN], m[:readN]) {
					possible = true
					break
				}
			}
			if !possible {
				return false
			}
		}
		if err != nil {
			return false
		}
	}
	return true
}

func (s *Server) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s.acmeManager != nil {
		if s.verifySNI && normalizeDomain(hello.ServerName) == "" {
			return nil, common.NewError("missing sni in client hello")
		}
		return s.acmeManager.GetCertificate(hello)
	}
	s.keyPairLock.RLock()
	defer s.keyPairLock.RUnlock()
	if len(s.keyPair) == 0 {
		return nil, common.NewError("no TLS certificate loaded")
	}
	if s.verifySNI {
		clientSNI := normalizeDomain(hello.ServerName)
		if clientSNI == "" {
			return nil, common.NewError("missing sni in client hello")
		}
		matched := false
		if normalizeDomain(s.sni) != "" {
			matched = isDomainNameMatched(s.sni, clientSNI)
		} else if s.keyPair[0].Leaf != nil {
			if isDomainNameMatched(s.keyPair[0].Leaf.Subject.CommonName, clientSNI) {
				matched = true
			}
			for _, name := range s.keyPair[0].Leaf.DNSNames {
				if isDomainNameMatched(name, clientSNI) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return nil, common.NewError("sni mismatched: " + hello.ServerName + ", expected: " + s.sni)
		}
	}
	return &s.keyPair[0], nil
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.underlay.AcceptConn(&Tunnel{})
		if err != nil {
			select {
			case <-s.ctx.Done():
			default:
				log.Fatal(common.NewError("transport accept error" + err.Error()))
			}
			return
		}
		go func(conn net.Conn) {
			nextProtos := s.alpn
			if s.nextHTTP.Load() && len(nextProtos) > 0 {
				filtered := make([]string, 0, len(nextProtos))
				for _, p := range nextProtos {
					if !strings.EqualFold(p, "h2") {
						filtered = append(filtered, p)
					}
				}
				if len(filtered) == 0 {
					filtered = []string{"http/1.1"}
				}
				nextProtos = filtered
			}

			tlsConfig := &tls.Config{
				MinVersion:               tls.VersionTLS12,
				CipherSuites:             s.cipherSuite,
				PreferServerCipherSuites: s.PreferServerCipher,
				SessionTicketsDisabled:   !s.sessionTicket,
				NextProtos:               nextProtos,
				KeyLogWriter:             s.keyLogger,
				GetCertificate:           s.getCertificate,
			}

			handshakeRewindConn := common.NewRewindConn(conn)
			handshakeRewindConn.SetBufferSize(2048)

			if s.handshakeTimeout > 0 {
				_ = conn.SetDeadline(time.Now().Add(s.handshakeTimeout))
			}

			tlsConn := tls.Server(handshakeRewindConn, tlsConfig)
			err := tlsConn.Handshake()
			handshakeRewindConn.StopBuffering()
			_ = conn.SetDeadline(time.Time{})

			if err != nil {
				if strings.Contains(err.Error(), "first record does not look like a TLS handshake") {
					// not a valid tls client hello
					handshakeRewindConn.Rewind()
					log.Error(common.NewError("failed to perform tls handshake with " + tlsConn.RemoteAddr().String() + ", redirecting").Base(err))
					switch {
					case s.fallbackAddress != nil:
						s.redir.Redirect(&redirector.Redirection{
							InboundConn:   handshakeRewindConn,
							RedirectTo:    s.fallbackAddress,
							ProxyProtocol: s.fallbackProxyProtocol,
						})
					case s.httpResp != nil:
						_, _ = handshakeRewindConn.Write(s.httpResp)
						handshakeRewindConn.Close()
					default:
						handshakeRewindConn.Close()
					}
				} else {
					tlsConn.Close()
					log.Error(common.NewError("tls handshake failed").Base(err))
				}
				return
			}

			state := tlsConn.ConnectionState()
			if s.acmeManager != nil && state.NegotiatedProtocol == acme.ALPNProto {
				log.Info("completed ACME TLS-ALPN-01 challenge from", conn.RemoteAddr())
				_ = tlsConn.Close()
				return
			}

			log.Info("tls connection from", conn.RemoteAddr())
			log.Trace("tls handshake", tls.CipherSuiteName(state.CipherSuite), state.DidResume, state.NegotiatedProtocol)

			// Fast path for standard Trojan mode (no WebSocket overlay registered) or HTTP/2 ALPN:
			// hand directly to upper layer without blocking on http.ReadRequest.
			if !s.nextHTTP.Load() || state.NegotiatedProtocol == "h2" {
				select {
				case s.connChan <- &transport.Conn{
					Conn: tlsConn,
				}:
				case <-s.ctx.Done():
					_ = tlsConn.Close()
				}
				return
			}

			// WebSocket overlay is registered: fast-screen 1..4 bytes for HTTP/1.1 method prefix
			// so non-HTTP streams (Trojan / AEAD / short probes) never stall waiting for ReadRequest.
			rewindConn := common.NewRewindConn(tlsConn)
			rewindConn.SetBufferSize(1024)
			if s.handshakeTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(s.handshakeTimeout))
			}
			isHTTP := hasHTTP1MethodPrefix(rewindConn)
			rewindConn.Rewind()
			var httpReq *http.Request
			if isHTTP {
				r := bufio.NewReader(rewindConn)
				httpReq, err = http.ReadRequest(r)
				if err != nil {
					isHTTP = false
				}
				rewindConn.Rewind()
			}
			_ = conn.SetReadDeadline(time.Time{})
			rewindConn.StopBuffering()

			if !isHTTP {
				select {
				case s.connChan <- &transport.Conn{
					Conn: rewindConn,
				}:
				case <-s.ctx.Done():
					rewindConn.Close()
				}
				return
			}

			log.Debug("http req: ", httpReq)
			select {
			case s.wsChan <- &transport.Conn{
				Conn: rewindConn,
			}:
			case <-s.ctx.Done():
				rewindConn.Close()
			}
		}(conn)
	}
}

func (s *Server) AcceptConn(overlay tunnel.Tunnel) (tunnel.Conn, error) {
	if _, ok := overlay.(*websocket.Tunnel); ok {
		s.nextHTTP.Store(true)
		log.Debug("next proto http")
		select {
		case conn := <-s.wsChan:
			return conn, nil
		case <-s.ctx.Done():
			return nil, common.NewError("transport server closed")
		}
	}
	select {
	case conn := <-s.connChan:
		return conn, nil
	case <-s.ctx.Done():
		return nil, common.NewError("transport server closed")
	}
}

func (s *Server) AcceptPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	panic("not supported")
}

func (s *Server) reloadKeyPair(keyPath, certPath, password string) error {
	keyPair, err := loadKeyPair(keyPath, certPath, password)
	if err != nil {
		return err
	}
	s.keyPairLock.Lock()
	s.keyPair = []tls.Certificate{*keyPair}
	s.keyPairLock.Unlock()
	return nil
}

func (s *Server) checkKeyPairLoop(checkRate time.Duration, keyPath string, certPath string, password string) {
	lastKeyBytes, _ := os.ReadFile(keyPath)
	lastCertBytes, _ := os.ReadFile(certPath)
	ticker := time.NewTicker(checkRate)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			log.Debug("checking cert...")
			keyBytes, err := os.ReadFile(keyPath)
			if err != nil {
				log.Error(common.NewError("tls failed to check key").Base(err))
				continue
			}
			certBytes, err := os.ReadFile(certPath)
			if err != nil {
				log.Error(common.NewError("tls failed to check cert").Base(err))
				continue
			}
			if !bytes.Equal(keyBytes, lastKeyBytes) || !bytes.Equal(lastCertBytes, certBytes) {
				log.Info("new key pair detected")
				if err := s.reloadKeyPair(keyPath, certPath, password); err != nil {
					log.Error(common.NewError("tls failed to load new key pair").Base(err))
					continue
				}
				lastKeyBytes = keyBytes
				lastCertBytes = certBytes
			}
		case <-s.ctx.Done():
			log.Debug("exiting")
			return
		}
	}
}

func loadKeyPair(keyPath string, certPath string, password string) (*tls.Certificate, error) {
	if password != "" {
		keyFile, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, common.NewError("failed to load key file").Base(err)
		}
		keyBlock, _ := pem.Decode(keyFile)
		if keyBlock == nil {
			return nil, common.NewError("failed to decode key file")
		}
		decryptedKey, err := x509.DecryptPEMBlock(keyBlock, []byte(password))
		if err != nil {
			return nil, common.NewError("failed to decrypt key").Base(err)
		}
		decryptedPEM := pem.EncodeToMemory(&pem.Block{
			Type:  keyBlock.Type,
			Bytes: decryptedKey,
		})

		certFile, err := os.ReadFile(certPath)
		if err != nil {
			return nil, common.NewError("failed to load cert file").Base(err)
		}

		keyPair, err := tls.X509KeyPair(certFile, decryptedPEM)
		if err != nil {
			return nil, err
		}
		keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
		if err != nil {
			return nil, common.NewError("failed to parse leaf certificate").Base(err)
		}

		return &keyPair, nil
	}
	keyPair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, common.NewError("failed to load key pair").Base(err)
	}
	keyPair.Leaf, err = x509.ParseCertificate(keyPair.Certificate[0])
	if err != nil {
		return nil, common.NewError("failed to parse leaf certificate").Base(err)
	}
	return &keyPair, nil
}

// NewServer creates a tls layer server
func NewServer(ctx context.Context, underlay tunnel.Server) (*Server, error) {
	cfg := config.FromContext(ctx, Name).(*Config)

	var fallbackAddress *tunnel.Address
	var httpResp []byte
	if cfg.TLS.FallbackPort != 0 {
		if cfg.TLS.FallbackHost == "" {
			cfg.TLS.FallbackHost = cfg.RemoteHost
			log.Warn("empty tls fallback address")
		}
		fallbackAddress = tunnel.NewAddressFromHostPort("tcp", cfg.TLS.FallbackHost, cfg.TLS.FallbackPort)
		fallbackConn, err := net.DialTimeout("tcp", fallbackAddress.String(), 5*time.Second)
		if err != nil {
			return nil, common.NewError("invalid fallback address").Base(err)
		}
		fallbackConn.Close()
	} else {
		log.Warn("empty tls fallback port")
		if cfg.TLS.HTTPResponseFileName != "" {
			httpRespBody, err := os.ReadFile(cfg.TLS.HTTPResponseFileName)
			if err != nil {
				return nil, common.NewError("invalid response file").Base(err)
			}
			httpResp = httpRespBody
		} else {
			log.Warn("empty tls http response")
		}
	}

	ctx, cancel := context.WithCancel(ctx)

	var (
		keyPairs    []tls.Certificate
		acmeManager *autocert.Manager
	)
	alpn := append([]string(nil), cfg.TLS.ALPN...)
	if cfg.Websocket.Enabled && len(alpn) > 0 {
		filtered := make([]string, 0, len(alpn))
		for _, p := range alpn {
			if !strings.EqualFold(p, "h2") {
				filtered = append(filtered, p)
			}
		}
		if len(filtered) == 0 {
			filtered = []string{"http/1.1"}
		}
		alpn = filtered
	}

	if cfg.TLS.ACME.Enabled {
		var err error
		acmeManager, err = setupACME(ctx, cfg.TLS.ACME, cfg.TLS.SNI)
		if err != nil {
			cancel()
			return nil, err
		}
		hasACMEProto := false
		for _, p := range alpn {
			if p == acme.ALPNProto {
				hasACMEProto = true
				break
			}
		}
		if !hasACMEProto {
			alpn = append(alpn, acme.ALPNProto)
		}
	} else {
		keyPair, err := loadKeyPair(cfg.TLS.KeyPath, cfg.TLS.CertPath, cfg.TLS.KeyPassword)
		if err != nil {
			cancel()
			return nil, common.NewError("tls failed to load key pair").Base(err)
		}
		keyPairs = []tls.Certificate{*keyPair}
	}

	var keyLogger io.WriteCloser
	if cfg.TLS.KeyLogPath != "" {
		log.Warn("tls key logging activated. USE OF KEY LOGGING COMPROMISES SECURITY. IT SHOULD ONLY BE USED FOR DEBUGGING.")
		file, err := os.OpenFile(cfg.TLS.KeyLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			cancel()
			return nil, common.NewError("failed to open key log file").Base(err)
		}
		keyLogger = file
	}

	var cipherSuite []uint16
	if len(cfg.TLS.Cipher) != 0 {
		cipherSuite = fingerprint.ParseCipher(strings.Split(cfg.TLS.Cipher, ":"))
	}

	handshakeTimeout := defaultTLSHandshakeTimeout
	if cfg.TLS.HandshakeTimeout > 0 {
		handshakeTimeout = time.Duration(cfg.TLS.HandshakeTimeout) * time.Second
	}

	server := &Server{
		underlay:              underlay,
		fallbackAddress:       fallbackAddress,
		fallbackProxyProtocol: cfg.TLS.FallbackProxyProtocol,
		handshakeTimeout:      handshakeTimeout,
		httpResp:              httpResp,
		verifySNI:             cfg.TLS.VerifyHostName,
		sni:                   cfg.TLS.SNI,
		alpn:                  alpn,
		PreferServerCipher:    cfg.TLS.PreferServerCipher,
		sessionTicket:         cfg.TLS.ReuseSession,
		connChan:              make(chan tunnel.Conn, 32),
		wsChan:                make(chan tunnel.Conn, 32),
		redir:                 redirector.NewRedirector(ctx),
		keyPair:               keyPairs,
		acmeManager:           acmeManager,
		keyLogger:             keyLogger,
		cipherSuite:           cipherSuite,
		ctx:                   ctx,
		cancel:                cancel,
	}

	go server.acceptLoop()
	if acmeManager == nil && cfg.TLS.KeyPath != "" && cfg.TLS.CertPath != "" {
		go server.watchReloadSignal(cfg.TLS.KeyPath, cfg.TLS.CertPath, cfg.TLS.KeyPassword)
		if cfg.TLS.CertCheckRate > 0 {
			go server.checkKeyPairLoop(
				time.Second*time.Duration(cfg.TLS.CertCheckRate),
				cfg.TLS.KeyPath,
				cfg.TLS.CertPath,
				cfg.TLS.KeyPassword,
			)
		}
	}

	log.Debug("tls server created")
	return server, nil
}
