package common

import (
	"bytes"
	"crypto/rand"
	"testing"

)

func TestBufferedReader(t *testing.T) {
	payload := [1024]byte{}
	rand.Reader.Read(payload[:])
	rawReader := bytes.NewBuffer(payload[:])
	r := RewindReader{
		rawReader: rawReader,
	}
	r.SetBufferSize(2048)
	buf1 := make([]byte, 512)
	buf2 := make([]byte, 512)
	Must2(r.Read(buf1))
	r.Rewind()
	Must2(r.Read(buf2))
	if !bytes.Equal(buf1, buf2) {
		t.Fail()
	}
	buf3 := make([]byte, 512)
	Must2(r.Read(buf3))
	if !bytes.Equal(buf3, payload[512:]) {
		t.Fail()
	}
	r.Rewind()
	buf4 := make([]byte, 1024)
	Must2(r.Read(buf4))
	if !bytes.Equal(payload[:], buf4) {
		t.Fail()
	}
}

type recordSpyWriter struct {
	writes []int
	buf    bytes.Buffer
}

func (w *recordSpyWriter) Write(p []byte) (int, error) {
	w.writes = append(w.writes, len(p))
	return w.buf.Write(p)
}

func TestCopyBufferShaped(t *testing.T) {
	payload := make([]byte, 64*1024)
	_, _ = rand.Reader.Read(payload)

	spy := &recordSpyWriter{}
	n, err := CopyBufferShaped(spy, bytes.NewReader(payload), EarlyShapeQuota)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if int(n) != len(payload) || !bytes.Equal(spy.buf.Bytes(), payload) {
		t.Fatalf("payload mismatch: wrote %d, expected %d", n, len(payload))
	}
	if len(spy.writes) < 18 {
		t.Fatalf("expected early 16KiB to be split into multiple randomized records, got only %d writes", len(spy.writes))
	}
	if spy.writes[0] < shapeMinChunk || spy.writes[0] > shapeMaxChunk {
		t.Fatalf("expected first shaped write in [%d, %d], got %d", shapeMinChunk, shapeMaxChunk, spy.writes[0])
	}
	if spy.writes[len(spy.writes)-1] != BufferSize32K {
		t.Fatalf("expected bulk data after quota to pass through as full 32KiB buffer, got %d", spy.writes[len(spy.writes)-1])
	}
}
