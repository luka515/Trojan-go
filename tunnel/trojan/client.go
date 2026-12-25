package trojan

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/p4gefau1t/trojan-go/api"
	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/config"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/statistic"
	"github.com/p4gefau1t/trojan-go/statistic/memory"
	"github.com/p4gefau1t/trojan-go/tunnel"
	"github.com/p4gefau1t/trojan-go/tunnel/mux"
)

const (
	MaxPacketSize = 1024 * 8
)

const (
	Connect   tunnel.Command = 1
	Associate tunnel.Command = 3
	Mux       tunnel.Command = 0x7f
)

type OutboundConn struct {
	sent   atomic.Uint64
	recv   atomic.Uint64
	closed atomic.Bool

	metadata          *tunnel.Metadata
	user              statistic.User
	padding           bool
	flushTimer        *time.Timer
	headerWrittenOnce sync.Once
	net.Conn
}

func (c *OutboundConn) Metadata() *tunnel.Metadata {
	return c.metadata
}

func (c *OutboundConn) WriteHeader(payload []byte) (bool, error) {
	var err error
	written := false
	c.headerWrittenOnce.Do(func() {
		if c.flushTimer != nil {
			c.flushTimer.Stop()
		}
		hash := c.user.Hash()
		bufPtr := common.GetBuffer8K()
		defer common.PutBuffer8K(bufPtr)

		buf := bytes.NewBuffer((*bufPtr)[:0])
		crlf := []byte{0x0d, 0x0a}
		buf.WriteString(hash)
		buf.Write(crlf)
		c.metadata.WriteTo(buf)
		buf.Write(crlf)

		if c.padding {
			var rnd [1]byte
			_, _ = rand.Read(rnd[:])
			padLen := 16 + int(rnd[0]) // 16..271 bytes random padding
			var padLenBuf [2]byte
			binary.BigEndian.PutUint16(padLenBuf[:], uint16(padLen))
			buf.Write(padLenBuf[:])
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			buf.Write(pad)
		}

		if payload != nil {
			buf.Write(payload)
		}
		_, err = c.Conn.Write(buf.Bytes())
		if err == nil {
			written = true
		}
	})
	return written, err
}

func (c *OutboundConn) Write(p []byte) (int, error) {
	written, err := c.WriteHeader(p)
	if err != nil {
		return 0, common.NewError("trojan failed to flush header with payload").Base(err)
	}
	if written {
		if len(p) > 0 {
			c.user.AddTraffic(len(p), 0)
			c.sent.Add(uint64(len(p)))
		}
		return len(p), nil
	}
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.user.AddTraffic(n, 0)
		c.sent.Add(uint64(n))
	}
	return n, err
}

func (c *OutboundConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.user.AddTraffic(0, n)
		c.recv.Add(uint64(n))
	}
	return n, err
}

func (c *OutboundConn) Close() error {
	c.closed.Store(true)
	if c.flushTimer != nil {
		c.flushTimer.Stop()
	}
	log.Info("connection to", c.metadata, "closed", "sent:", common.HumanFriendlyTraffic(c.sent.Load()), "recv:", common.HumanFriendlyTraffic(c.recv.Load()))
	return c.Conn.Close()
}

type Client struct {
	underlay tunnel.Client
	user     statistic.User
	padding  bool
	ctx      context.Context
	cancel   context.CancelFunc
}

func (c *Client) Close() error {
	c.cancel()
	return c.underlay.Close()
}

func (c *Client) DialConn(addr *tunnel.Address, overlay tunnel.Tunnel) (tunnel.Conn, error) {
	conn, err := c.underlay.DialConn(addr, &Tunnel{})
	if err != nil {
		return nil, err
	}
	newConn := &OutboundConn{
		Conn:    conn,
		user:    c.user,
		padding: c.padding,
		metadata: &tunnel.Metadata{
			Command: Connect,
			Address: addr,
		},
	}
	if _, ok := overlay.(*mux.Tunnel); ok {
		newConn.metadata.Command = Mux
	}

	// If the trojan header is still buffered after 100 ms, the client may expect
	// server-first protocol data (e.g. SSH/SMTP), so flush the header once.
	newConn.flushTimer = time.AfterFunc(100*time.Millisecond, func() {
		if !newConn.closed.Load() {
			_, _ = newConn.WriteHeader(nil)
		}
	})
	return newConn, nil
}

func (c *Client) DialPacket(tunnel.Tunnel) (tunnel.PacketConn, error) {
	fakeAddr := &tunnel.Address{
		DomainName:  "UDP_CONN",
		AddressType: tunnel.DomainName,
	}
	conn, err := c.underlay.DialConn(fakeAddr, &Tunnel{})
	if err != nil {
		return nil, err
	}
	return &PacketConn{
		Conn: &OutboundConn{
			Conn:    conn,
			user:    c.user,
			padding: c.padding,
			metadata: &tunnel.Metadata{
				Command: Associate,
				Address: fakeAddr,
			},
		},
	}, nil
}

func NewClient(ctx context.Context, client tunnel.Client) (*Client, error) {
	ctx, cancel := context.WithCancel(ctx)
	auth, err := statistic.NewAuthenticator(ctx, memory.Name)
	if err != nil {
		cancel()
		return nil, err
	}

	cfg := config.FromContext(ctx, Name).(*Config)
	if cfg.API.Enabled {
		go api.RunService(ctx, Name+"_CLIENT", auth)
	}

	var user statistic.User
	for _, u := range auth.ListUsers() {
		user = u
		break
	}
	if user == nil {
		cancel()
		return nil, common.NewError("no valid user found")
	}

	log.Debug("trojan client created")
	return &Client{
		underlay: client,
		ctx:      ctx,
		user:     user,
		padding:  cfg.Padding,
		cancel:   cancel,
	}, nil
}

func (c *OutboundConn) UnwrapConn() net.Conn {
	return c.Conn
}
