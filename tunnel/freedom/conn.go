package freedom

import (
	"bytes"
	"context"
	"net"

	"github.com/txthinking/socks5"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

const MaxPacketSize = 1024 * 8

type Conn struct {
	net.Conn
}

func (c *Conn) Metadata() *tunnel.Metadata {
	return nil
}

type PacketConn struct {
	*net.UDPConn
	resolver     *fallbackResolver
	preferIPv4   bool
	blockPrivate bool
	ctx          context.Context
}

func (c *PacketConn) WriteWithMetadata(p []byte, m *tunnel.Metadata) (int, error) {
	return c.WriteTo(p, m.Address)
}

func (c *PacketConn) ReadWithMetadata(p []byte) (int, *tunnel.Metadata, error) {
	n, udpAddr, err := c.ReadFromUDP(p)
	if err != nil {
		return 0, nil, err
	}
	ip := udpAddr.IP
	addrType := tunnel.IPv6
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
		addrType = tunnel.IPv4
	}
	return n, &tunnel.Metadata{
		Address: &tunnel.Address{
			IP:          ip,
			Port:        udpAddr.Port,
			NetworkType: "udp",
			AddressType: addrType,
		},
	}, nil
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if c.blockPrivate && common.IsPrivateIP(udpAddr.IP) {
			return 0, common.NewError("freedom blocked private udp address: " + udpAddr.String())
		}
		return c.WriteToUDP(p, udpAddr)
	}
	tAddr := addr.(*tunnel.Address)
	var ip net.IP
	if tAddr.AddressType == tunnel.DomainName && c.resolver != nil {
		ctx := c.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		ips, err := c.resolver.ResolveIPs(ctx, tAddr.DomainName, c.preferIPv4)
		if err != nil {
			return 0, err
		}
		for _, candidate := range ips {
			if c.blockPrivate && common.IsPrivateIP(candidate) {
				continue
			}
			ip = candidate
			break
		}
		if ip == nil {
			return 0, common.NewError("freedom blocked private udp address: " + tAddr.String())
		}
	} else {
		var err error
		ip, err = tAddr.ResolveIP()
		if err != nil {
			return 0, err
		}
		if c.blockPrivate && common.IsPrivateIP(ip) {
			return 0, common.NewError("freedom blocked private udp address: " + tAddr.String())
		}
	}
	udpAddr := &net.UDPAddr{
		IP:   ip,
		Port: tAddr.Port,
	}
	return c.WriteToUDP(p, udpAddr)
}

type SocksPacketConn struct {
	net.PacketConn
	socksAddr   *net.UDPAddr
	socksClient *socks5.Client
}

func (c *SocksPacketConn) WriteWithMetadata(payload []byte, metadata *tunnel.Metadata) (int, error) {
	bufPtr := common.GetBuffer8K()
	defer common.PutBuffer8K(bufPtr)

	buf := bytes.NewBuffer((*bufPtr)[:0])
	buf.Write([]byte{0, 0, 0}) // RSV, FRAG
	common.Must(metadata.Address.WriteTo(buf))
	buf.Write(payload)
	_, err := c.PacketConn.WriteTo(buf.Bytes(), c.socksAddr)
	if err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (c *SocksPacketConn) ReadWithMetadata(payload []byte) (int, *tunnel.Metadata, error) {
	bufPtr := common.GetBuffer8K()
	defer common.PutBuffer8K(bufPtr)

	buf := *bufPtr
	n, _, err := c.PacketConn.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}
	if n < 4 {
		return 0, nil, common.NewError("socks5 udp packet too short")
	}
	addr := new(tunnel.Address)
	r := bytes.NewReader(buf[3:n])
	if err := addr.ReadFrom(r); err != nil {
		return 0, nil, common.NewError("socks5 failed to parse addr in the packet").Base(err)
	}
	length, err := r.Read(payload)
	if err != nil {
		return 0, nil, err
	}
	return length, &tunnel.Metadata{
		Address: addr,
	}, nil
}

func (c *SocksPacketConn) Close() error {
	c.socksClient.Close()
	return c.PacketConn.Close()
}

func (c *Conn) UnwrapConn() net.Conn {
	return c.Conn
}
