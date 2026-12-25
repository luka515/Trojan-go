package trojan

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/api"
	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/redirector"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	"github.com/p4gefau1t/trojan-go/statistic/mysql"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/mux"
)

const (
	defaultAuthTimeout = 15 * time.Second
	maxPaddingLen      = 4096
	trojanHashHeader   = 58 // 56-byte lowercase hex SHA224 + "\r\n"
)

func isLowerHex(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')
}

// InboundConn is a trojan inbound connection
type InboundConn struct {
	sent atomic.Uint64
	recv atomic.Uint64

	net.Conn
	auth     statistic.Authenticator
	user     statistic.User
	hash     string
	metadata *tunnel.Metadata
	ip       string
	ipAdded  bool
	padding  bool
}

func (c *InboundConn) Metadata() *tunnel.Metadata {
	return c.metadata
}

func (c *InboundConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.sent.Add(uint64(n))
		c.user.AddTraffic(n, 0)
	}
	return n, err
}

func (c *InboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.recv.Add(uint64(n))
		c.user.AddTraffic(0, n)
	}
	return n, err
}

func (c *InboundConn) Close() error {
	if c.metadata != nil {
		log.Info("user", c.hash, "from", c.Conn.RemoteAddr(), "tunneling to", c.metadata.Address, "closed",
			"sent:", common.HumanFriendlyTraffic(c.sent.Load()), "recv:", common.HumanFriendlyTraffic(c.recv.Load()))
	}
	if c.ipAdded && c.user != nil {
		c.user.DelIP(c.ip)
		c.ipAdded = false
	}
	return c.Conn.Close()
}

func (c *InboundConn) Auth() error {
	// Stream-validate the 58-byte prefix (56 lowercase hex chars + CRLF) as bytes arrive
	// so short HTTP/1.1, HTTP/2 ("PRI *"), or arbitrary probe packets fall back immediately
	// without waiting for 58 bytes or auth_timeout.
	var header [trojanHashHeader]byte
	readN := 0
	for readN < trojanHashHeader {
		n, err := c.Conn.Read(header[readN:])
		for i := readN; i < readN+n; i++ {
			b := header[i]
			if (i < 56 && !isLowerHex(b)) || (i == 56 && b != '\r') || (i == 57 && b != '\n') {
				return common.NewError("invalid trojan header prefix")
			}
		}
		readN += n
		if err != nil {
			return common.NewError("failed to read hash").Base(err)
		}
	}

	hashStr := string(header[:56])
	valid, user := c.auth.AuthUser(hashStr)
	if !valid {
		return common.NewError("invalid hash:" + hashStr)
	}
	c.hash = hashStr
	c.user = user

	ip, _, err := net.SplitHostPort(c.Conn.RemoteAddr().String())
	if err != nil {
		return common.NewError("failed to parse host:" + c.Conn.RemoteAddr().String()).Base(err)
	}

	c.ip = ip
	if !user.AddIP(ip) {
		return common.NewError("ip limit reached")
	}
	c.ipAdded = true

	// Roll back IP accounting if the remainder of the header fails to parse.
	authOK := false
	defer func() {
		if !authOK && c.ipAdded {
			user.DelIP(c.ip)
			c.ipAdded = false
		}
	}()

	c.metadata = &tunnel.Metadata{}
	if err := c.metadata.ReadFrom(c.Conn); err != nil {
		return err
	}

	var crlf [2]byte
	if _, err = io.ReadFull(c.Conn, crlf[:]); err != nil {
		return err
	}
	if crlf[0] != 0x0d || crlf[1] != 0x0a {
		return common.NewError("invalid crlf after metadata")
	}

	if c.padding {
		var padLenBuf [2]byte
		if _, err := io.ReadFull(c.Conn, padLenBuf[:]); err != nil {
			return common.NewError("failed to read padding length").Base(err)
		}
		padLen := int(binary.BigEndian.Uint16(padLenBuf[:]))
		if padLen > maxPaddingLen {
			return common.NewError(fmt.Sprintf("padding length %d exceeds limit %d", padLen, maxPaddingLen))
		}
		if padLen > 0 {
			if _, err := io.CopyN(io.Discard, c.Conn, int64(padLen)); err != nil {
				return common.NewError("failed to drain padding").Base(err)
			}
		}
	}

	authOK = true
	return nil
}

// Server is a trojan tunnel server
type Server struct {
	auth                  statistic.Authenticator
	redir                 *redirector.Redirector
	redirAddr             *tunnel.Address
	fallbackProxyProtocol bool
	authTimeout           time.Duration
	padding               bool
	underlay              tunnel.Server
	connChan              chan tunnel.Conn
	muxChan               chan tunnel.Conn
	packetChan            chan tunnel.PacketConn
	ctx                   context.Context
	cancel                context.CancelFunc
}

func (s *Server) Close() error {
	s.cancel()
	return s.underlay.Close()
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.underlay.AcceptConn(&Tunnel{})
		if err != nil {
			log.Error(common.NewError("trojan failed to accept conn").Base(err))
			select {
			case <-s.ctx.Done():
				return
			default:
			}
			continue
		}
		go func(conn tunnel.Conn) {
			rewindConn := common.NewRewindConn(conn)
			rewindConn.SetBufferSize(128)
			defer rewindConn.StopBuffering()

			inboundConn := &InboundConn{
				Conn:    rewindConn,
				auth:    s.auth,
				padding: s.padding,
			}

			if s.authTimeout > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(s.authTimeout))
			}
			err := inboundConn.Auth()
			_ = conn.SetReadDeadline(time.Time{})

			if err != nil {
				rewindConn.Rewind()
				rewindConn.StopBuffering()
				log.Warn(common.NewError("connection with invalid trojan header from " + rewindConn.RemoteAddr().String()).Base(err))
				s.redir.Redirect(&redirector.Redirection{
					RedirectTo:    s.redirAddr,
					InboundConn:   rewindConn,
					ProxyProtocol: s.fallbackProxyProtocol,
				})
				return
			}

			rewindConn.StopBuffering()
			switch inboundConn.metadata.Command {
			case Connect:
				if inboundConn.metadata.DomainName == "MUX_CONN" {
					select {
					case s.muxChan <- inboundConn:
						log.Debug("mux(r) connection")
					case <-s.ctx.Done():
						inboundConn.Close()
					}
				} else {
					select {
					case s.connChan <- inboundConn:
						log.Debug("normal trojan connection")
					case <-s.ctx.Done():
						inboundConn.Close()
					}
				}
			case Associate:
				select {
				case s.packetChan <- &PacketConn{
					Conn: inboundConn,
				}:
					log.Debug("trojan udp connection")
				case <-s.ctx.Done():
					inboundConn.Close()
				}
			case Mux:
				select {
				case s.muxChan <- inboundConn:
					log.Debug("mux connection")
				case <-s.ctx.Done():
					inboundConn.Close()
				}
			default:
				log.Error(common.NewError(fmt.Sprintf("unknown trojan command %d", inboundConn.metadata.Command)))
				inboundConn.Close()
			}
		}(conn)
	}
}

func (s *Server) AcceptConn(nextTunnel tunnel.Tunnel) (tunnel.Conn, error) {
	switch nextTunnel.(type) {
	case *mux.Tunnel:
		select {
		case t := <-s.muxChan:
			return t, nil
		case <-s.ctx.Done():
			return nil, common.NewError("trojan client closed")
		}
	default:
		select {
		case t := <-s.connChan:
			return t, nil
		case <-s.ctx.Done():
			return nil, common.NewError("trojan client closed")
		}
	}
}

func (s *Server) AcceptPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	select {
	case t := <-s.packetChan:
		return t, nil
	case <-s.ctx.Done():
		return nil, common.NewError("trojan client closed")
	}
}

func NewServer(ctx context.Context, underlay tunnel.Server) (*Server, error) {
	cfg := config.FromContext(ctx, Name).(*Config)
	ctx, cancel := context.WithCancel(ctx)

	var auth statistic.Authenticator
	var err error
	if cfg.MySQL.Enabled {
		log.Debug("mysql enabled")
		auth, err = statistic.NewAuthenticator(ctx, mysql.Name)
	} else {
		log.Debug("auth by config file")
		auth, err = statistic.NewAuthenticator(ctx, memory.Name)
	}
	if err != nil {
		cancel()
		return nil, common.NewError("trojan failed to create authenticator").Base(err)
	}

	if cfg.API.Enabled {
		go api.RunService(ctx, Name+"_SERVER", auth)
	}

	authTimeout := defaultAuthTimeout
	if cfg.AuthTimeout > 0 {
		authTimeout = time.Duration(cfg.AuthTimeout) * time.Second
	}

	redirAddr := tunnel.NewAddressFromHostPort("tcp", cfg.RemoteHost, cfg.RemotePort)
	s := &Server{
		underlay:              underlay,
		auth:                  auth,
		redirAddr:             redirAddr,
		fallbackProxyProtocol: cfg.FallbackProxyProtocol,
		authTimeout:           authTimeout,
		padding:               cfg.Padding,
		connChan:              make(chan tunnel.Conn, 32),
		muxChan:               make(chan tunnel.Conn, 32),
		packetChan:            make(chan tunnel.PacketConn, 32),
		ctx:                   ctx,
		cancel:                cancel,
		redir:                 redirector.NewRedirector(ctx),
	}

	if !cfg.DisableHTTPCheck {
		redirConn, err := net.DialTimeout("tcp", redirAddr.String(), 5*time.Second)
		if err != nil {
			cancel()
			return nil, common.NewError("invalid redirect address. check your http server: " + redirAddr.String()).Base(err)
		}
		redirConn.Close()
	}

	go s.acceptLoop()
	log.Debug("trojan server created")
	return s, nil
}

func (c *InboundConn) UnwrapConn() net.Conn {
	return c.Conn
}
