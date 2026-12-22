package semantic

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

type waf2026Control struct {
	AppFamily      string            `json:"app_family"`
	Body           string            `json:"body"`
	BodyEncoding   string            `json:"body_encoding"`
	EventID        string            `json:"event_id"`
	Headers        map[string]string `json:"headers"`
	Method         string            `json:"method"`
	StrictDecision string            `json:"strict_decision"`
	Target         string            `json:"target"`
	Version        string            `json:"version"`
	WSMessage      *string           `json:"ws_message"`
}

func openWAF2026Controls(t *testing.T) (*gzip.Reader, func()) {
	t.Helper()
	path := filepath.Join("testdata", "waf2026_normal_controls.jsonl.gz")
	file, err := os.Open(path)
	if err != nil {
		t.Fatalf("open WAF 2026 controls: %v", err)
	}
	reader, err := gzip.NewReader(file)
	if err != nil {
		file.Close()
		t.Fatalf("open WAF 2026 gzip stream: %v", err)
	}
	return reader, func() {
		_ = reader.Close()
		_ = file.Close()
	}
}

func TestWAF2026NormalControlsFixtureIsComplete(t *testing.T) {
	reader, closeReader := openWAF2026Controls(t)
	defer closeReader()

	apps := map[string]int{}
	versions := map[string]int{}
	total := 0
	decoder := json.NewDecoder(reader)
	for {
		var control waf2026Control
		err := decoder.Decode(&control)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode control %d: %v", total+1, err)
		}
		if control.EventID == "" || control.Method == "" || !strings.HasPrefix(control.Target, "/") {
			t.Fatalf("invalid control %d: %+v", total+1, control)
		}
		if control.StrictDecision == "" || control.Version == "" {
			t.Fatalf("missing provenance fields in control %s", control.EventID)
		}
		apps[control.AppFamily]++
		versions[control.Version]++
		total++
	}

	if total != 12000 {
		t.Fatalf("WAF 2026 control count = %d, want 12000", total)
	}
	wantApps := map[string]int{"rest": 2800, "json": 2400, "websocket": 1600, "graphql": 1200, "static": 1000, "form": 1000, "soap": 800, "multipart": 800, "grpc": 400}
	if fmt.Sprint(apps) != fmt.Sprint(wantApps) {
		t.Fatalf("WAF 2026 app distribution = %v, want %v", apps, wantApps)
	}
	wantVersions := map[string]int{"HTTP/1.1": 4000, "HTTP/2": 4000, "HTTP/3": 4000}
	if fmt.Sprint(versions) != fmt.Sprint(wantVersions) {
		t.Fatalf("WAF 2026 version distribution = %v, want %v", versions, wantVersions)
	}
}

// TestWAF2026NormalControlsSemanticBaseline is an opt-in false-positive
// measurement. Every protocol family is sent through the production semantic
// analyzer; WebSocket messages are supplied through the adapter metadata seam
// and gRPC rows retain their framed protobuf body.
func TestWAF2026NormalControlsSemanticBaseline(t *testing.T) {
	if strings.TrimSpace(os.Getenv("SEMANTIC_WAF2026_CONTROLS")) != "1" {
		t.Skip("set SEMANTIC_WAF2026_CONTROLS=1 to measure the WAF 2026 controls")
	}
	reader, closeReader := openWAF2026Controls(t)
	defer closeReader()

	analyzer := NewAnalyzer("block", 2)
	decoder := json.NewDecoder(reader)
	processed, falsePositives := 0, 0
	for {
		var control waf2026Control
		err := decoder.Decode(&control)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("decode baseline row: %v", err)
		}
		body := control.Body
		if control.BodyEncoding == "base64" {
			decoded, err := base64.StdEncoding.DecodeString(body)
			if err != nil {
				t.Fatalf("decode body %s: %v", control.EventID, err)
			}
			body = string(decoded)
		}
		req, err := http.NewRequest(control.Method, control.Target, strings.NewReader(body))
		if err != nil {
			t.Fatalf("build request %s: %v", control.EventID, err)
		}
		for key, value := range control.Headers {
			req.Header.Set(key, value)
		}
		switch control.Version {
		case "HTTP/2":
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		case "HTTP/3":
			req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/3.0", 3, 0
		}
		reqCtx, err := engine.NewRequestContext(req, "default")
		if err != nil {
			t.Fatalf("build request context %s: %v", control.EventID, err)
		}
		if control.WSMessage != nil {
			reqCtx.Metadata["ws_message"] = *control.WSMessage
		}
		result, err := analyzer.Detect(context.Background(), reqCtx)
		if err != nil {
			t.Fatalf("analyze control %s: %v", control.EventID, err)
		}
		processed++
		profile := classifySemanticProtocol(req, []byte(body))
		if profile.Family != control.AppFamily {
			t.Fatalf("control %s classified as %v, want %s", control.EventID, profile, control.AppFamily)
		}
		if result != nil {
			falsePositives++
		}
	}
	if processed != 12000 {
		t.Fatalf("WAF 2026 semantic baseline processed=%d, want 12000", processed)
	}
	if falsePositives != 0 {
		t.Fatalf("WAF 2026 semantic baseline false positives=%d", falsePositives)
	}
	t.Logf("WAF 2026 semantic baseline: processed=%d false_positives=%d", processed, falsePositives)
}
