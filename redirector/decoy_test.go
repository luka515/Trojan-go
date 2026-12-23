package redirector

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestBuiltInDecoyServerStatic(t *testing.T) {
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
}
