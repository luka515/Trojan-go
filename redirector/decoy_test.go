package redirector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestBuiltInDecoyServerStaticAndH2C(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	addr, err := startDecoyServerWithConfig(ctx, FallbackServerConfig{
		Enabled:      true,
		ListenAddr:   "127.0.0.1:0",
		Mode:         "static",
		ServerHeader: "nginx/1.24.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.Get("http://" + addr.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Server"); got != "nginx/1.24.0" {
		t.Fatalf("expected Server header nginx/1.24.0, got %q", got)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "Welcome") {
		t.Fatalf("unexpected body: %s", string(body))
	}

	resp404, err := http.Get("http://" + addr.String() + "/nonexistent-probe")
	if err != nil {
		t.Fatal(err)
	}
	defer resp404.Body.Close()
	if resp404.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown path, got %d", resp404.StatusCode)
	}
	body404, _ := io.ReadAll(resp404.Body)
	if strings.Contains(string(body404), "404 page not found") || !strings.Contains(string(body404), "<h1>404 Not Found</h1>") {
		t.Fatalf("expected nginx HTML 404 body without Go default fingerprint, got: %s", string(body404))
	}

	resp405, err := http.Post("http://"+addr.String()+"/", "text/plain", strings.NewReader("probe"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp405.Body.Close()
	if resp405.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST, got %d", resp405.StatusCode)
	}

	h2Protocols := new(http.Protocols)
	h2Protocols.SetUnencryptedHTTP2(true)
	h2Client := &http.Client{
		Transport: &http.Transport{
			Protocols: h2Protocols,
		},
	}
	respH2, err := h2Client.Get("http://" + addr.String() + "/")
	if err != nil {
		t.Fatalf("expected unencrypted HTTP/2 fallback to succeed, got: %v", err)
	}
	defer respH2.Body.Close()
	if respH2.ProtoMajor != 2 || respH2.StatusCode != http.StatusOK {
		t.Fatalf("expected HTTP/2 200 OK, got proto=%s status=%d", respH2.Proto, respH2.StatusCode)
	}
}
