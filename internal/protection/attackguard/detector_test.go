package attackguard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

func TestDetectorBlocksKnownExploitProbes(t *testing.T) {
	tests := []struct {
		name string
		url  string
		body string
		cve  string
	}{
		{"log4shell", "https://example.test/search?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D", "", "CVE-2021-44228"},
		{"spring4shell", "https://example.test/login", "class.module.classLoader.resources.context.parent.pipeline.first.pattern=%25%7Bc2%7Di", "CVE-2022-22965"},
		{"struts", "https://example.test/action", "%{#_memberAccess['allowStaticMethodAccess']=true}", "CVE-2017-5638"},
		{"apache-traversal", "https://example.test/cgi-bin/.%2e/.%2e/.%2e/etc/passwd", "", "CVE-2021-41773"},
		{"proxyshell", "https://example.test/autodiscover/autodiscover.json?@evil.example/powershell", "", "CVE-2021-34473"},
		{"citrix-traversal", "https://example.test/vpn/../vpns/cfg/smb.conf", "", "CVE-2019-19781"},
		{"php-cgi", "https://example.test/index.php?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp%3A%2F%2Finput", "", "CVE-2012-1823"},
		{"php-cgi-2024", "https://example.test/index.php?%ADd+allow_url_include%3d1&auto_prepend_file=php%3A%2F%2Finput", "", "CVE-2024-4577"},
		{"phpunit", "https://example.test/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "<?php echo 1;", "CVE-2017-9841"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.url, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "struts" {
				req.Header.Set("Content-Type", "%{(#_='multipart/form-data').(#dm=@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS)}")
			}
			ctx, err := engine.NewRequestContext(req, "site-a")
			if err != nil {
				t.Fatal(err)
			}
			result, err := New("block").Detect(context.Background(), ctx)
			if err != nil || result == nil || result.Action != engine.ActionBlock {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			if !strings.Contains(result.Message, tc.cve) {
				t.Fatalf("message=%q", result.Message)
			}
			if strings.Contains(result.Payload, "evil.example") || strings.Contains(result.Payload, "memberAccess") {
				t.Fatalf("sensitive request material leaked into detection payload: %q", result.Payload)
			}
		})
	}
}

func TestStrutsRuleRequiresOGNLInContentType(t *testing.T) {
	req, err := http.NewRequest(http.MethodPost, "https://example.test/action", strings.NewReader("%{#_memberAccess['allowStaticMethodAccess']=true}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "multipart/form-data; boundary=fixture")
	ctx, err := engine.NewRequestContext(req, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	result, err := New("block").Detect(context.Background(), ctx)
	if err != nil || result == nil || result.DetectorID != detectorID+".ognl-expression" {
		t.Fatalf("ordinary multipart body was mislabeled as CVE-2017-5638: result=%+v err=%v", result, err)
	}
}

func TestDetectorHonorsMonitorAndOffModes(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.test/?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D", nil)
	ctx, err := engine.NewRequestContext(req, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := New("monitor").Detect(context.Background(), ctx); got == nil || got.Action != engine.ActionLog {
		t.Fatalf("monitor=%+v", got)
	}
	if got, _ := New("off").Detect(context.Background(), ctx); got != nil {
		t.Fatalf("off=%+v", got)
	}
}

func TestDetectorInspectsComponentsSeparately(t *testing.T) {
	const endpoint = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
	const lookup = "%24%7Bjndi%3Aldap%3A%2F%2Fx%7D"
	cases := []struct {
		name, target, body string
		headers            http.Header
		want               string
	}{
		{"git config", "/.git/config", "", nil, "sensitive-metadata"},
		{"local env", "/.env.local", "", nil, "sensitive-metadata"},
		{"example env", "/.env.example", "", nil, ""},
		{"ordinary filenames", "/assets/.env.schema", "", nil, ""},
		{"file link in query", "/help?topic=" + endpoint, "", nil, ""},
		{"lookalike endpoint", endpoint + ".html", "", nil, ""},
		{"path not query", "/docs?uri=/vpn/../vpns/", "", nil, ""},
		{"path is not a parent segment", "/cgi-bin/report.../events", "", nil, ""},
		{"php docs", "/manual?-d+allow_url_include%3D1", "auto_prepend_file=php://input", nil, ""},
		{"php split", "/index.php?-d+allow_url_include%3D1", "auto_prepend_file=php://input", nil, ""},
		{"cloud prose", "/search?q=169.254.169.254", "Read metadata.google.internal in the manual", nil, ""},
		{"unrelated external host", "/import?url=https://metadata.google.internal.example.test/computeMetadata/v1/", "", nil, ""},
		{"cloud endpoint", "/import?url=https%3A%2F%2Fmetadata.google.internal%2FcomputeMetadata%2Fv1%2F", "", nil, "cloud-metadata-ssrf"},
		{"json cloud endpoint", "/import", `{"source":"http://169.254.169.254/latest/meta-data/"}`, nil, "cloud-metadata-ssrf"},
		{"ordinary OGNL text", "/docs?topic=ognl.api", "See @ognl and ognl.OgnlContext", nil, ""},
		{"ordinary content-type", "/docs", "", http.Header{"Content-Type": {"multipart/form-data; boundary=ognl.example"}}, ""},
		{"reserved header name", "/", "", http.Header{"X-Middleware-Subrequest": {""}}, "next-middleware-subrequest"},
		{"reserved name in prose", "/", "x-middleware-subrequest", nil, ""},
		{"custom header", "/", "", http.Header{"X-Custom": {"clean", lookup}}, "log4shell-jndi"},
		{"header priority", "/", "", http.Header{"A-Large": {strings.Repeat("a", maxHeaderInspect)}, "User-Agent": {lookup}}, "log4shell-jndi"},
		{"split header values", "/", "", http.Header{"X-Custom": {"%24%7B", "jndi:"}}, ""},
		{"split query and body", "/?q=%24%7B", "jndi:", nil, ""},
		{"malformed adjacent escape", "/?q=%zz" + lookup, "", nil, "log4shell-jndi"},
		{"body bound", "/", strings.Repeat("a", maxInspectBytes) + lookup, nil, ""},
		{"query bound", "/?x=" + strings.Repeat("a", maxInspectBytes) + lookup, "", nil, ""},
		{"independent body budget", "/?x=" + strings.Repeat("a", maxInspectBytes), lookup, nil, "log4shell-jndi"},
		{"header value bound", "/", "", http.Header{"X-Test": {strings.Repeat("a", maxHeaderValue) + lookup}}, ""},
		{"java serialized marker", "/", "aced0005:TemplatesImpl", nil, "java-deserialization"},
		{"java class name in prose", "/", "package java.lang.Runtime", nil, ""},
	}
	d := New("block")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodPost, tc.target, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header = tc.headers
			rc := &engine.RequestContext{Request: req, DecodedBody: []byte(tc.body)}
			hit, err := d.Detect(t.Context(), rc)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if hit != nil {
					t.Fatalf("unexpected match: %+v", hit)
				}
				return
			}
			if hit == nil || hit.DetectorID != detectorID+"."+tc.want || hit.Payload != tc.want || !hit.Detected || hit.Action != engine.ActionBlock {
				t.Fatalf("want %q, got %+v", tc.want, hit)
			}
			if hit.ContinueInspection != (hit.Severity == engine.SeverityHigh) {
				t.Errorf("wrong early exit for %s", tc.want)
			}
			if tc.want == "next-middleware-subrequest" && !strings.Contains(hit.Message, "CVE-2025-29927") {
				t.Error("missing header rule reference")
			}
		})
	}
}

func TestHeaderBudgetIsDeterministic(t *testing.T) {
	h := http.Header{"X-Z": {"%24%7Bjndi%3Aldap%3A%2F%2Fx%7D"}, "X-A": {strings.Repeat("x", maxHeaderValue), strings.Repeat("y", maxHeaderValue)}}
	for range 100 {
		if hit := inspectHeaders(h); hit != nil {
			t.Fatalf("unexpected match outside shared budget: %v", hit)
		}
	}
}

func BenchmarkDetectorBenign(b *testing.B) {
	for _, n := range []int{0, 1024, maxInspectBytes} {
		b.Run(fmt.Sprintf("body-%d", n), func(b *testing.B) {
			r, err := http.NewRequest(http.MethodPost, "/shop/list?page=1&filter=sale", nil)
			if err != nil {
				b.Fatal(err)
			}
			r.Header.Set("User-Agent", "Browser/1.0")
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json")
			rc := &engine.RequestContext{Request: r, DecodedBody: []byte(strings.Repeat("a", n))}
			d := New("block")
			b.ReportAllocs()
			for b.Loop() {
				hit, err := d.Detect(b.Context(), rc)
				if err != nil || hit != nil {
					b.Fatalf("unexpected match: %+v %v", hit, err)
				}
			}
		})
	}
}
func TestDetectorHonorsCanceledContext(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, err := engine.NewRequestContext(req, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := New("block").Detect(canceled, ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled detection returned result=%+v err=%v", got, err)
	}
}

func TestDetectorDoesNotBlockBenignText(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPost, "https://example.test/search?q=class.module.binding", strings.NewReader("ordinary text"))
	ctx, err := engine.NewRequestContext(req, "site-a")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := New("block").Detect(context.Background(), ctx); got != nil {
		t.Fatalf("unexpected detection=%+v", got)
	}
}
