package common

import (
	"io"
	"sync"
)

const (
	// BufferSize32K is used for TCP stream forwarding.
	BufferSize32K = 32 * 1024
	// BufferSize8K is used for UDP packets and protocol headers.
	BufferSize8K = 8 * 1024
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
// Standard io.CopyBuffer still fast-paths WriterTo/ReaderFrom (e.g. Linux splice)
// before falling back to the pooled buffer.
func CopyBuffer(dst io.Writer, src io.Reader) (int64, error) {
	bufPtr := GetBuffer32K()
	defer PutBuffer32K(bufPtr)
	return io.CopyBuffer(dst, src, *bufPtr)
}
