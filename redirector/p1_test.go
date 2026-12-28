package redirector

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReverseProxyStealthHeadersAndRedirectRewrite(t *testing.T) {
	var gotXFF, gotOrigin, gotHost string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Get("X-Forwarded-For")
		gotOrigin = r.Header.Get("Origin")
		gotHost = r.Host
		w.Header().Set("X-Powered-By", "secret-backend")
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://"+r.Host+"/landing")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	handler, err := buildDecoyHandler(FallbackServerConfig{
		Mode:         "reverse_proxy",
		ReverseProxy: upstream.URL,
	})
	if err != nil {
		t.Fatalf("buildDecoyHandler failed: %v", err)
	}

	decoySrv := httptest.NewServer(handler)
	defer decoySrv.Close()

	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, _ := http.NewRequest(http.MethodGet, decoySrv.URL+"/hello", nil)
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.Header.Set("Origin", decoySrv.URL)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /hello failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if string(body) != "upstream-ok" {
		t.Fatalf("unexpected body %q", string(body))
	}
	if gotXFF != "" {
		t.Fatalf("expected X-Forwarded-For stripped, got %q", gotXFF)
	}
	if !strings.HasPrefix(gotOrigin, upstream.URL) {
		t.Fatalf("expected Origin rewritten to upstream %q, got %q", upstream.URL, gotOrigin)
	}
	if gotHost == "" || !strings.HasSuffix(upstream.URL, gotHost) {
		t.Fatalf("expected Host rewritten to upstream host, got %q", gotHost)
	}
	if resp.Header.Get("X-Powered-By") != "" {
		t.Fatalf("expected X-Powered-By stripped")
	}

	resp2, err := client.Get(decoySrv.URL + "/redirect")
	if err != nil {
		t.Fatalf("GET /redirect failed: %v", err)
	}
	_ = resp2.Body.Close()
	if loc := resp2.Header.Get("Location"); loc != "/landing" {
		t.Fatalf("expected relative Location /landing, got %q", loc)
	}
}

func TestRedirectorGracefulHalfClose(t *testing.T) {
	// 模拟收到客户端 EOF 后延迟 120ms 再回包的后端服务
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen target failed: %v", err)
	}
	defer targetLn.Close()

	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.ReadAll(conn)
		time.Sleep(120 * time.Millisecond)
		_, _ = conn.Write([]byte("full-graceful-response"))
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := NewRedirector(ctx)

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen front failed: %v", err)
	}
	defer frontLn.Close()

	go func() {
		inbound, err := frontLn.Accept()
		if err != nil {
			return
		}
		r.Redirect(&Redirection{
			InboundConn: inbound,
			RedirectTo:  targetLn.Addr(),
		})
	}()

	rawClient, err := net.Dial("tcp", frontLn.Addr().String())
	if err != nil {
		t.Fatalf("dial front failed: %v", err)
	}
	defer rawClient.Close()
	tcpClient := rawClient.(*net.TCPConn)

	if _, err := tcpClient.Write([]byte("probe-request")); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	// 客户端立刻发送 FIN 半关闭，验证 Redirector 不会提前截断后端回包
	if err := tcpClient.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	_ = tcpClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(tcpClient)
	if err != nil {
		t.Fatalf("read response failed: %v", err)
	}
	if string(got) != "full-graceful-response" {
		t.Fatalf("expected full-graceful-response, got %q", string(got))
	}
}
