package trojan

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/tunnel"
)

type PacketConn struct {
	tunnel.Conn
}

func (c *PacketConn) ReadFrom(payload []byte) (int, net.Addr, error) {
	return c.ReadWithMetadata(payload)
}

func (c *PacketConn) WriteTo(payload []byte, addr net.Addr) (int, error) {
	var address *tunnel.Address
	switch a := addr.(type) {
	case *tunnel.Address:
		address = a
	case *net.UDPAddr:
		ip := a.IP
		addrType := tunnel.IPv6
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
			addrType = tunnel.IPv4
		}
		address = &tunnel.Address{
			IP:          ip,
			Port:        a.Port,
			NetworkType: "udp",
			AddressType: addrType,
		}
	default:
		var err error
		address, err = tunnel.NewAddressFromAddr("udp", addr.String())
		if err != nil {
			return 0, err
		}
	}
	m := &tunnel.Metadata{
		Address: address,
	}
	return c.WriteWithMetadata(payload, m)
}

func (c *PacketConn) WriteWithMetadata(payload []byte, metadata *tunnel.Metadata) (int, error) {
	bufPtr := common.GetBuffer8K()
	defer common.PutBuffer8K(bufPtr)

	w := bytes.NewBuffer((*bufPtr)[:0])
	if err := metadata.Address.WriteTo(w); err != nil {
		return 0, err
	}

	length := len(payload)
	if length > 65535 {
		return 0, common.NewError("udp payload exceeds 65535 bytes")
	}
	var header [4]byte
	binary.BigEndian.PutUint16(header[:2], uint16(length))
	header[2] = 0x0d
	header[3] = 0x0a

	w.Write(header[:])
	w.Write(payload)

	_, err := c.Conn.Write(w.Bytes())
	return len(payload), err
}

func (c *PacketConn) ReadWithMetadata(payload []byte) (int, *tunnel.Metadata, error) {
	addr := &tunnel.Address{
		NetworkType: "udp",
	}
	if err := addr.ReadFrom(c.Conn); err != nil {
		return 0, nil, common.NewError("failed to parse udp packet addr").Base(err)
	}

	var header [4]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, nil, common.NewError("failed to read udp packet header")
	}
	if header[2] != 0x0d || header[3] != 0x0a {
		return 0, nil, common.NewError("invalid crlf in udp packet")
	}
	length := int(binary.BigEndian.Uint16(header[:2]))

	if len(payload) < length || length > MaxPacketSize {
		_, _ = io.CopyN(io.Discard, c.Conn, int64(length)) // drain the rest of the packet
		return 0, nil, common.NewError("incoming packet size is too large")
	}

	if _, err := io.ReadFull(c.Conn, payload[:length]); err != nil {
		return 0, nil, common.NewError("failed to read payload")
	}

	return length, &tunnel.Metadata{
		Address: addr,
	}, nil
}
