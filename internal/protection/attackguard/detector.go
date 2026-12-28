// Package attackguard matches narrow request shapes independently of the broad
// semantic switches. A match identifies a probe, not a vulnerable origin.
package attackguard

import (
	"bytes"
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine/decoder"
)

const (
	detectorID       = "protection.attackguard"
	maxInspectBytes  = 64 << 10 // each of path, query and decoded body
	maxHeaderInspect = 8 << 10
	maxHeaderValue   = 4 << 10
	maxHeaderKeys    = 64
)

type rule struct {
	id, category, message string
}

var (
	nextMiddleware = rule{"next-middleware-subrequest", "protocol_enforcement", "Reserved Next.js middleware header at ingress (CVE-2025-29927)"}
	log4shell      = rule{"log4shell-jndi", "log4shell", "Log4Shell JNDI lookup probe (CVE-2021-44228)"}
	spring         = rule{"spring4shell-classloader", "rce", "Spring class-loader binding probe (CVE-2022-22965)"}
	struts         = rule{"struts-content-type-ognl", "rce", "Struts multipart OGNL probe (CVE-2017-5638)"}
	ognl           = rule{"ognl-expression", "rce", "OGNL member access expression"}
	apache         = rule{"apache-path-traversal", "lfi", "Apache CGI traversal probe (CVE-2021-41773/CVE-2021-42013)"}
	citrix         = rule{"citrix-path-traversal", "lfi", "Citrix ADC traversal probe (CVE-2019-19781)"}
	exchange       = rule{"exchange-proxyshell", "rce", "Exchange ProxyShell autodiscover probe (CVE-2021-34473)"}
	phpCGI         = rule{"php-cgi-argument-injection", "rce", "PHP-CGI argument injection probe (CVE-2012-1823)"}
	phpSoftHyphen  = rule{"php-cgi-soft-hyphen-argument-injection", "rce", "PHP-CGI soft hyphen argument probe (CVE-2024-4577)"}
	phpUnit        = rule{"phpunit-eval-stdin", "rce", "PHPUnit eval-stdin endpoint probe (CVE-2017-9841)"}
	javaObject     = rule{"java-deserialization", "rce", "Java serialized object with gadget markers"}
	exposure       = rule{"sensitive-metadata", "exposure", "Sensitive deployment metadata request"}
	metadata       = rule{"cloud-metadata-ssrf", "ssrf", "Cloud metadata endpoint in request input"}

	jndiPattern     = regexp.MustCompile(`\$\{[^\r\n{}]{0,64}jndi\s*:`)
	ognlPattern     = regexp.MustCompile(`[%$]\{[^{}\r\n]{0,256}(?:#_memberaccess\b|@ognl\.ognlcontext@|#context\s*\[)`)
	springPattern   = regexp.MustCompile(`class\.module\.classloader\.(?:resources\.)?context\.parent\.pipeline\.first\b`)
	javaGadget      = regexp.MustCompile(`(?:ro0ab|aced0005).{0,256}(?:invokertransformer|templatesimpl|commons\.collections|ysoserial|java\.lang\.(?:runtime|processbuilder))`)
	proxyShellQuery = regexp.MustCompile(`^[^#\s]{0,1000}@[a-z0-9._-]+/powershell(?:[/?&]|$)`)
	phpCGIArgs      = regexp.MustCompile(`^d[+\s]*allow_url_include=1(?:[+&\s]|$)`)
	exposurePath    = regexp.MustCompile(`/(?:\.git/(?:config|head|index)|\.svn/entries|\.env(?:\.(?:local|production|prod|dev|development|staging|backup|bak))?|\.aws/credentials)$`)
	metadataURL     = regexp.MustCompile(`(?:^|=\s*|:\s*["']\s*)https?://(?:169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal)(?::[0-9]{1,5})?/(?:latest/(?:meta-data|user-data|api/token)|computemetadata/v1|metadata/instance)(?:[/?"'&\s]|$)`)
)

// Detector is immutable and shared by requests to one site.
type Detector struct{ action engine.Action }

func New(mode string) *Detector {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off":
		return &Detector{engine.ActionPass}
	case "monitor", "log":
		return &Detector{engine.ActionLog}
	default:
		return &Detector{engine.ActionBlock}
	}
}

func (d *Detector) ID() string    { return detectorID }
func (d *Detector) Name() string  { return "Automated exploit and CVE probe guard" }
func (d *Detector) Priority() int { return 288 } // after custom rules, before the semantic group

func (d *Detector) Detect(ctx context.Context, rc *engine.RequestContext) (*engine.DetectionResult, error) {
	if d == nil || d.action == engine.ActionPass || rc == nil || rc.Request == nil {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := rc.Request
	hit := inspectHeaders(r.Header)
	if hit == nil && r.URL != nil {
		// URL.Path already includes one unescape by net/http. Do not reconstruct
		// RequestURI: path-only rules must never see a query or fragment.
		path := strings.ReplaceAll(strings.ToLower(decode(r.URL.Path, 2)), `\`, "/")
		hit = inspectTarget(path, decode(r.URL.RawQuery, 3))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hit == nil && len(rc.DecodedBody) > 0 {
		body := rc.DecodedBody[:min(len(rc.DecodedBody), maxInspectBytes)]
		// Every inspectInput rule requires a percent escape, an expression
		// introducer, a dotted name or a serialization marker containing 0.
		// Skip string allocation and case folding for ordinary text lacking them.
		if bytes.IndexByte(body, '%') >= 0 || bytes.IndexByte(body, '$') >= 0 || bytes.IndexByte(body, '.') >= 0 || bytes.IndexByte(body, '0') >= 0 {
			hit = inspectInput(strings.ToLower(decode(string(body), 3)))
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if hit == nil {
		return nil, nil
	}
	severity := engine.SeverityCritical
	if hit == &exposure || hit == &nextMiddleware {
		severity = engine.SeverityHigh
	}
	// Never retain a request sample: the fields may contain credentials.
	// A high-severity recommendation may only be logged on low-sensitivity
	// sites. Don't let that hide a critical result from the semantic analyzer.
	return &engine.DetectionResult{
		ContinueInspection: severity < engine.SeverityCritical && d.action == engine.ActionBlock,
		Detected:           true, DetectorID: detectorID + "." + hit.id,
		Category: hit.category, Severity: severity, Action: d.action, Confidence: 0.99,
		Message: hit.message, Payload: hit.id}, nil
}

func inspectTarget(path, rawQuery string) *rule {
	if strings.Contains(path, "/.") && exposurePath.MatchString(path) {
		return &exposure
	}
	if strings.Contains(path, "/../") {
		if _, tail, ok := strings.Cut(path, "/cgi-bin/"); ok && (strings.HasPrefix(tail, "../") || strings.Contains(tail, "/../")) {
			return &apache
		}
		if strings.Contains(path, "/vpn/../vpns/") {
			return &citrix
		}
	}
	if strings.HasSuffix(path, "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php") {
		return &phpUnit
	}
	if hit := inspectExpression(path); hit != nil {
		return hit
	}
	if rawQuery == "" {
		return nil
	}
	if strings.HasSuffix(path, "/autodiscover/autodiscover.json") && proxyShellQuery.MatchString(strings.ToLower(rawQuery)) {
		return &exchange
	}
	if strings.HasSuffix(path, ".php") || strings.HasSuffix(path, "/php-cgi") || strings.HasSuffix(path, "/php-cgi.exe") {
		// Keep the single-byte Windows representation intact until the argument
		// prefix is classified; UTF-8 case folding would replace an invalid byte.
		for _, prefix := range []string{"-", "\xad", "\u00ad"} {
			if tail, ok := strings.CutPrefix(rawQuery, prefix); ok {
				args := strings.ToLower(tail)
				if phpCGIArgs.MatchString(args) && strings.Contains(args, "auto_prepend_file=php://input") {
					if prefix == "-" {
						return &phpCGI
					}
					return &phpSoftHyphen
				}
			}
		}
	}
	return inspectInput(strings.ToLower(rawQuery))
}

func inspectInput(text string) *rule {
	switch {
	case strings.Contains(text, "class.module.") && springPattern.MatchString(text):
		return &spring
	case strings.Contains(text, "://") && metadataURL.MatchString(text):
		return &metadata
	case (strings.Contains(text, "ro0ab") || strings.Contains(text, "aced0005")) && javaGadget.MatchString(text):
		return &javaObject
	}
	return inspectExpression(text)
}

func inspectExpression(text string) *rule {
	if !strings.Contains(text, "{") {
		return nil
	}
	if strings.Contains(text, "jndi") && jndiPattern.MatchString(text) {
		return &log4shell
	}
	if (strings.Contains(text, "%{") || strings.Contains(text, "${")) && ognlPattern.MatchString(text) {
		return &ognl
	}
	return nil
}

// Reserve the first part of the budget for common inputs. Inspect additional
// headers in a stable order when the set is small; never join header values.
var priorityHeaders = []string{"Content-Type", "User-Agent", "Referer", "X-Forwarded-For", "X-Api-Version", "Origin", "Cookie"}

func inspectHeaders(h http.Header) *rule {
	if len(h) == 0 {
		return nil
	}
	if _, present := h["X-Middleware-Subrequest"]; present {
		return &nextMiddleware
	}
	remaining := maxHeaderInspect
	check := func(name string) *rule {
		for _, value := range h[name] {
			if remaining <= 0 {
				break
			}
			n := min(len(value), maxHeaderValue, remaining)
			remaining -= n + 1 // account for repeated empty values too
			if !strings.ContainsAny(value[:n], "%$") {
				continue
			}
			text := strings.ToLower(decode(value[:n], 3))
			hit := inspectExpression(text)
			if hit == &ognl && strings.EqualFold(name, "Content-Type") && strings.Contains(text, "multipart/form-data") {
				return &struts
			}
			if hit != nil {
				return hit
			}
		}
		return nil
	}
	for _, key := range priorityHeaders {
		if hit := check(key); hit != nil {
			return hit
		}
	}
	if remaining <= 0 || len(h) > maxHeaderKeys {
		return nil
	}
	var buf [maxHeaderKeys]string
	keys := buf[:0]
	for name := range h {
		if strings.EqualFold(name, "X-Middleware-Subrequest") {
			return &nextMiddleware
		}
		if len(name) <= 128 && !slices.Contains(priorityHeaders, name) {
			keys = append(keys, name)
		}
	}
	slices.Sort(keys)
	for _, key := range keys {
		if hit := check(key); hit != nil {
			return hit
		}
	}
	return nil
}

func decode(value string, depth int) string {
	value = value[:min(len(value), maxInspectBytes)]
	for range depth {
		next, changed := decoder.DecodePercentLayer(value)
		if !changed {
			break
		}
		value = next
	}
	return value
}

var _ engine.Detector = (*Detector)(nil)
