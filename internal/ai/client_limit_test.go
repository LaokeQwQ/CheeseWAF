package ai

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

type aiRoundTripFunc func(*http.Request) (*http.Response, error)

func (fn aiRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return fn(request)
}

func TestAIResponseLimitTransportBoundsJSONAndStreams(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		limit       int64
	}{
		{name: "json", contentType: "application/json", limit: 32},
		{name: "stream", contentType: "text/event-stream", limit: 64},
		{name: "stream with parameters", contentType: "Text/Event-Stream; charset=utf-8", limit: 64},
		{name: "json with parameters", contentType: "application/json; profile=\"text/event-stream\"", limit: 32},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transport := &aiResponseLimitTransport{
				jsonLimit:   32,
				streamLimit: 64,
				base: aiRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{"Content-Type": []string{test.contentType}},
						Body:       io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("x"), int(test.limit+1)))),
					}, nil
				}),
			}
			response, err := transport.RoundTrip(&http.Request{})
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if !errors.Is(err, errAIResponseTooLarge) {
				t.Fatalf("read error = %v, want response-too-large", err)
			}
			if int64(len(body)) != test.limit {
				t.Fatalf("read %d bytes, want %d", len(body), test.limit)
			}
		})
	}
}

func TestLoopbackHTTPURL(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"http://LOCALHOST:8080/v1", true},
		{"http://127.0.0.1/v1", true},
		{"http://[::1]/v1", true},
		{"https://localhost/v1", false},
		{"http://provider.example/v1", false},
		{"http://192.168.0.1/v1", false},
		{"http://user@localhost/v1", false},
		{"http://localhost/v1#fragment", false},
	} {
		if got := isLoopbackHTTPURL(tc.raw); got != tc.want {
			t.Errorf("isLoopbackHTTPURL(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestClientEnforcesOpenAIStreamLimitOnLoopbackHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		// SSE comments consume bytes without building a large delta in memory.
		comment := []byte(":" + strings.Repeat("x", 4094) + "\n")
		for sent := 0; sent <= maxAIStreamResponseBytes; sent += len(comment) {
			if sent == maxAIJSONResponseBytes {
				_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\n")
			}
			if _, err := w.Write(comment); err != nil {
				return
			}
		}
	}))
	defer server.Close()

	client := NewClientWithTimeout(config.AIConfig{
		Provider: "openai", APIBase: server.URL, APIKey: "test-secret", Model: "gpt-test", AllowPrivateAPIBase: true,
	}, 10*time.Second)
	var sawDelta bool
	_, err := client.CompleteWithUsageStream(context.Background(), []Message{{Role: "user", Content: "ping"}}, func(event AssistantTraceEvent) {
		if event.Type == "content_delta" && event.Message == "ok" {
			sawDelta = true
		}
	})
	if !sawDelta {
		t.Fatalf("stream stopped before delta just beyond JSON limit: %v", err)
	}
	if !errors.Is(err, errAIResponseTooLarge) {
		t.Fatalf("expected stream limit error, got %v", err)
	}
}

func TestClientRejectsOpenAICrossOriginRedirectOnLoopbackHTTP(t *testing.T) {
	var redirectedRequests int
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirectedRequests++
	}))
	defer target.Close()

	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/chat/completions", http.StatusFound)
	}))
	defer source.Close()

	client := NewClientWithTimeout(config.AIConfig{
		Provider: "openai", APIBase: source.URL, APIKey: "test-secret", Model: "gpt-test", AllowPrivateAPIBase: true,
	}, 10*time.Second)
	_, err := client.CompleteWithUsage(context.Background(), []Message{{Role: "user", Content: "ping"}})
	if err == nil {
		t.Fatal("cross-origin OpenAI loopback redirect unexpectedly succeeded")
	}
	if redirectedRequests != 0 {
		t.Fatalf("cross-origin redirect reached target: requests=%d", redirectedRequests)
	}
}
