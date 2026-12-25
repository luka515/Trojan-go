package common

import (
	"io"
	"math/rand/v2"
	"net"
	"sync"
)

const (
	// BufferSize32K is used for TCP stream forwarding.
	BufferSize32K = 32 * 1024
	// BufferSize8K is used for UDP packets and protocol headers.
	BufferSize8K = 8 * 1024

	// EarlyShapeQuota bounds downstream TLS record splitting to the initial 16KiB handshake window.
	EarlyShapeQuota    = 16 * 1024
	shapeThresholdSize = 1024
	shapeMinChunk      = 256
	shapeMaxChunk      = 960
)

var (
	bufferPool32K = sync.Pool{
		New: func() any {
			buf := make([]byte, BufferSize32K)
			return &buf
		},
	}
	bufferPool8K = sync.Pool{
		New: func() any {
			buf := make([]byte, BufferSize8K)
			return &buf
		},
	}
)

// GetBuffer32K retrieves a 32KiB byte slice pointer from the pool.
func GetBuffer32K() *[]byte {
	return bufferPool32K.Get().(*[]byte)
}

// PutBuffer32K returns a 32KiB byte slice pointer to the pool.
func PutBuffer32K(buf *[]byte) {
	if buf == nil || cap(*buf) < BufferSize32K {
		return
	}
	*buf = (*buf)[:BufferSize32K]
	bufferPool32K.Put(buf)
}

// GetBuffer8K retrieves an 8KiB byte slice pointer from the pool.
func GetBuffer8K() *[]byte {
	return bufferPool8K.Get().(*[]byte)
}

// PutBuffer8K returns an 8KiB byte slice pointer to the pool.
func PutBuffer8K(buf *[]byte) {
	if buf == nil || cap(*buf) < BufferSize8K {
		return
	}
	*buf = (*buf)[:BufferSize8K]
	bufferPool8K.Put(buf)
}

// CopyBuffer copies from src to dst using a pooled 32KiB buffer.
func CopyBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := GetBuffer32K()
	defer PutBuffer32K(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}

// CopyBufferShaped splits multi-kilobyte bursts (>1KiB) within the first shapeQuota bytes
// into randomized [256, 960] byte writes to disperse inner TLS handshake record sizes,
// then falls back to unsplit pooled 32KiB forwarding for bulk data.
func CopyBufferShaped(dst io.Writer, src io.Reader, shapeQuota int) (int64, error) {
	if shapeQuota <= 0 {
		return CopyBuffer(dst, src)
	}
	bufPtr := GetBuffer32K()
	defer PutBuffer32K(bufPtr)
	buf := *bufPtr

	var written int64
	remaining := shapeQuota

	for {
		nr, er := src.Read(buf)
		if nr > 0 {
			data := buf[:nr]
			if remaining > 0 && nr > shapeThresholdSize {
				for len(data) > 0 && remaining > 0 {
					chunk := shapeMinChunk + rand.IntN(shapeMaxChunk-shapeMinChunk+1)
					if chunk > len(data) {
						chunk = len(data)
					}
					nw, ew := dst.Write(data[:chunk])
					if nw > 0 {
						written += int64(nw)
						remaining -= nw
						data = data[nw:]
					}
					if ew != nil {
						return written, ew
					}
					if nw != chunk {
						return written, io.ErrShortWrite
					}
				}
				if len(data) > 0 {
					nw, ew := dst.Write(data)
					if nw > 0 {
						written += int64(nw)
					}
					if ew != nil {
						return written, ew
					}
					if nw != len(data) {
						return written, io.ErrShortWrite
					}
				}
			} else {
				nw, ew := dst.Write(data)
				if nw > 0 {
					written += int64(nw)
					if remaining > 0 {
						remaining -= nw
					}
				}
				if ew != nil {
					return written, ew
				}
				if nw != len(data) {
					return written, io.ErrShortWrite
				}
			}
		}
		if er != nil {
			if er != io.EOF {
				return written, er
			}
			break
		}
	}
	return written, nil
}

// TryCloseWrite attempts to half-close dst (sending TCP FIN or TLS close_notify)
// by unwrapping transparent stream wrappers while skipping multiplexed/framed layers.
func TryCloseWrite(c net.Conn) bool {
	for c != nil {
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
			return true
		}
		if u, ok := c.(interface{ UnwrapConn() net.Conn }); ok {
			c = u.UnwrapConn()
			continue
		}
		return false
	}
	return false
}
