package netguard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestValidateURLRejectsUnsafeEndpoints(t *testing.T) {
	policy := URLPolicy{Purpose: "provider", AllowedSchemes: []string{"http", "https"}}
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{name: "loopback", raw: "http://127.0.0.1/feed.json", want: "provider host IP must be public"},
		{name: "metadata", raw: "http://100.100.100.200/latest/meta-data", want: "provider host IP must be public"},
		{name: "credentials", raw: "https://user:pass@example.test/feed", want: "credentials in provider URL are not allowed"},
		{name: "fragment", raw: "https://example.test/feed#token", want: "fragments in provider URL are not allowed"},
		{name: "scheme", raw: "file:///etc/passwd", want: "only http and https provider URLs are allowed"},
		{name: "short IPv4", raw: "http://127.1/feed.json", want: "non-canonical numeric IP host"},
		{name: "decimal IPv4", raw: "http://2130706433/feed.json", want: "non-canonical numeric IP host"},
		{name: "hex IPv4", raw: "http://0x7f000001/feed.json", want: "non-canonical numeric IP host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ValidateURL(tt.raw, policy)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestHTTPClientRejectsPrivateResolvedAddress(t *testing.T) {
	client := NewHTTPClient(HTTPClientOptions{
		Timeout: 5 * time.Second,
		Resolver: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("10.0.0.8")}, nil
		},
		Policy: URLPolicy{Purpose: "provider", AllowedSchemes: []string{"http", "https"}},
	})
	_, err := client.Get("http://intel.example.test/feed.json")
	if err == nil || !strings.Contains(err.Error(), "provider host resolved to non-public IP") {
		t.Fatalf("expected DNS rebinding guard error, got %v", err)
	}
}

func TestHTTPClientAllowsPrivateWhenExplicit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client := NewHTTPClient(HTTPClientOptions{
		Timeout: 5 * time.Second,
		Resolver: func(context.Context, string, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP(host)}, nil
		},
		Policy: URLPolicy{Purpose: "provider", AllowedSchemes: []string{"http", "https"}, AllowPrivate: true},
	})
	resp, err := client.Get("http://intel.example.test:" + port + "/feed.json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected success from the local test server, got %s", resp.Status)
	}
}
