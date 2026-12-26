// Package response detects sensitive data in upstream responses.
package response

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
	"github.com/LaokeQwQ/CheeseWAF/internal/protection/tamper"
	"github.com/andybalholm/brotli"
)

const maxDecompressionRatio = 20

// Bound encoded/decoded working buffers, including allocation growth.
const maxInspectionMemory = 64 << 20

var inspectionMemory atomic.Int64

var errInspectionMemory = errors.New("response inspection memory budget exhausted")

type inspectionReservation struct {
	held        int64
	probe       [1]byte
	replayProbe bool
}

func (r *inspectionReservation) reserve(size int64) bool {
	for {
		used := inspectionMemory.Load()
		if size > maxInspectionMemory || used > maxInspectionMemory-size {
			return false
		}
		if inspectionMemory.CompareAndSwap(used, used+size) {
			r.held += size
			return true
		}
	}
}

func (r *inspectionReservation) release(size int64) {
	inspectionMemory.Add(-size)
	r.held -= size
}

// readInspectionBytes reserves each new allocation before growing. The old
// buffer remains charged during the copy, and encoded/decoded buffers share r.
func readInspectionBytes(reader io.Reader, limit, lengthHint int64, r *inspectionReservation) ([]byte, error) {
	var body []byte
	emptyReads := 0
	for int64(len(body)) < limit {
		var n int
		var err error
		if len(body) == cap(body) && lengthHint > 0 && int64(len(body)) == lengthHint {
			// A reader can return its final bytes before EOF. Probe once
			// rather than growing an exact fit just to discover EOF.
			n, err = reader.Read(r.probe[:])
			if n > 0 {
				if err != nil && err != io.EOF {
					return body, err
				}
				next := r.grow(body, limit, 0)
				if next == nil {
					// Preserve the byte between this prefix and the unread
					// stream when the site elects to serve a partial inspection.
					r.replayProbe = true
					return body, errInspectionMemory
				}
				body = append(next, r.probe[0])
			}
		} else {
			if len(body) == cap(body) {
				next := r.grow(body, limit, lengthHint)
				if next == nil {
					return body, errInspectionMemory
				}
				body = next
			}
			n, err = reader.Read(body[len(body):cap(body)])
			body = body[:len(body)+n]
		}
		if err == io.EOF {
			return body, nil
		}
		if err != nil {
			return body, err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= 100 {
				return body, io.ErrNoProgress
			}
		} else {
			emptyReads = 0
		}
	}
	return body, nil
}

func (r *inspectionReservation) grow(body []byte, limit, lengthHint int64) []byte {
	// A length hint may only reduce this growth step. Neither large
	// declarations nor undersized ones change the inspection limit.
	capacity := min(max(int64(cap(body))*2, 32<<10), limit)
	if lengthHint > int64(len(body)) && lengthHint < capacity {
		capacity = lengthHint
	}
	if !r.reserve(capacity) {
		return nil
	}
	next := make([]byte, len(body), int(capacity))
	copy(next, body)
	r.release(int64(cap(body)))
	return next
}

type Finding struct {
	Pattern    string `json:"pattern,omitempty"`
	Message    string `json:"message"`
	DetectorID string `json:"detector_id"`
	Category   string `json:"category"`
	Severity   string `json:"severity"`
	Reason     string `json:"reason,omitempty"`
	// Incomplete marks a coverage gap: the inspector could not read the whole
	// body, so the finding is not evidence of sensitive data either way.
	Incomplete bool `json:"incomplete,omitempty"`
	// Action is the failure policy's decision for an incomplete inspection
	// ("block" or "log"). Empty means the proxy keeps its own default.
	Action string `json:"action,omitempty"`
	// FailMode records which response.inspection.fail_mode produced Action.
	FailMode string `json:"fail_mode,omitempty"`
}

type Inspector struct {
	enabled  bool
	maxBody  int64
	failMode string
	rules    []responseRule
	verifier *tamper.Verifier
}

func New(cfg config.ResponseInspectionConfig) (*Inspector, error) {
	failMode, err := config.NormalizeResponseFailMode(cfg.Inspection.FailMode)
	if err != nil {
		return nil, err
	}
	if len(cfg.TamperSnapshots) > 0 && !cfg.Enabled {
		return nil, fmt.Errorf("response inspection must be enabled when tamper snapshots are configured")
	}
	if !cfg.Enabled {
		return &Inspector{failMode: failMode}, nil
	}
	if cfg.MaxBodyBytes < 0 || cfg.MaxBodyBytes > 1<<30 {
		return nil, fmt.Errorf("response inspection max body must be between 0 and 1 GiB")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = 1 << 20
	}
	patterns := cfg.SensitivePatterns
	if len(patterns) == 0 {
		patterns = []string{
			`AKIA[0-9A-Z]{16}`,
			`(?i)password\s*[=:]\s*['"]?[^'"\s]+`,
			`(?i)secret[_-]?key\s*[=:]\s*['"]?[^'"\s]+`,
			`(?i)BEGIN\s+(?:RSA|EC|OPENSSH)\s+PRIVATE\s+KEY`,
		}
	}
	inspector := &Inspector{enabled: true, maxBody: cfg.MaxBodyBytes, failMode: failMode}
	for _, pattern := range patterns {
		// CompileSafe is a construction-time gate: it rejects patterns whose
		// complexity score exceeds the budget before any response is scanned.
		// Matching itself stays on the stdlib regexp (see BoundedRegex.Regexp)
		// so a configured pattern can never silently truncate the body it is
		// supposed to inspect.
		safe, err := engine.CompileSafe(pattern)
		if err != nil {
			return nil, fmt.Errorf("compile response pattern %q: %w", pattern, err)
		}
		inspector.rules = append(inspector.rules, responseRule{Regexp: safe.Regexp(), prefix: foldedPrefix(pattern)})
	}
	if len(cfg.TamperSnapshots) > 0 {
		snapshots := make([]tamper.Snapshot, 0, len(cfg.TamperSnapshots))
		for _, snapshot := range cfg.TamperSnapshots {
			if int64(snapshot.Size) > cfg.MaxBodyBytes {
				return nil, fmt.Errorf("tamper snapshot %q exceeds response inspection limit", snapshot.URL)
			}
			snapshots = append(snapshots, tamper.Snapshot{
				URL: snapshot.URL, MAC: snapshot.MAC, Size: snapshot.Size, CapturedAt: snapshot.CapturedAt,
			})
		}
		verifier, err := tamper.NewVerifier([]byte(cfg.TamperKey), snapshots)
		if err != nil {
			return nil, fmt.Errorf("configure response tamper verifier: %w", err)
		}
		inspector.verifier = verifier
	}
	return inspector, nil
}

func (i *Inspector) Enabled() bool {
	return i != nil && i.enabled
}

// FailMode reports the resolved failure policy for an uninspectable body.
func (i *Inspector) FailMode() string {
	if i == nil || i.failMode == "" {
		return config.DefaultResponseFailMode
	}
	return i.failMode
}

type responseRule struct {
	*regexp.Regexp
	prefix []byte
}

// Go's regexp engine already accelerates case-sensitive literal prefixes.
// For a folded leading literal, derive a necessary condition from the parsed
// expression, not from pattern text. Never infer a prefix across alternatives,
// repetitions, captures or assertions.
func foldedPrefix(pattern string) []byte {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	if re.Op == syntax.OpConcat {
		re = re.Sub[0]
	}
	if re.Op != syntax.OpLiteral || re.Flags&syntax.FoldCase == 0 {
		return nil
	}
	var word [8]byte
	n := 0
	for _, r := range re.Rune {
		if n == len(word) || r >= utf8.RuneSelf || !unicode.IsLetter(r) {
			break
		}
		word[n] = byte(unicode.ToLower(r))
		n++
	}
	if n < 3 {
		return nil
	}
	return word[:n]
}

// Short and non-ASCII values take the original matcher (Unicode simple
// folding can map non-ASCII runes to ASCII). A possible match must still
// pass the original complete regexp in the original rule order.
func (rule responseRule) mayMatch(body []byte) bool {
	prefix := rule.prefix
	if len(prefix) == 0 || len(body) < 64 {
		return true
	}
	for i, c := range body {
		if c >= utf8.RuneSelf {
			return true
		}
		if c|0x20 == prefix[0] && len(body)-i >= len(prefix) && bytes.EqualFold(body[i:i+len(prefix)], prefix) {
			return true
		}
	}
	return false
}

func (i *Inspector) Inspect(body []byte) *Finding {
	if !i.Enabled() {
		return nil
	}
	for _, rule := range i.rules {
		if rule.mayMatch(body) && rule.Match(body) {
			return &Finding{
				Pattern: rule.String(), Message: "sensitive response data matched",
				DetectorID: "response.inspector", Category: "response", Severity: "high",
			}
		}
	}
	return nil
}

func (i *Inspector) InspectHTTP(resp *http.Response) (*Finding, error) {
	var request *http.Request
	if resp != nil {
		request = resp.Request
	}
	return i.InspectHTTPForRequest(resp, request)
}

// InspectHTTPForRequest inspects an upstream response once and replays its
// original transfer bytes. Authenticated snapshots use the public request URL,
// not the rewritten upstream URL.
func (i *Inspector) InspectHTTPForRequest(resp *http.Response, request *http.Request) (*Finding, error) {
	if !i.Enabled() || resp == nil {
		return nil, nil
	}
	for name, values := range resp.Header {
		for _, value := range values {
			if strings.EqualFold(name, "Set-Cookie") {
				if finding := php2shellCookieFinding(value); finding != nil {
					return finding, nil
				}
			}
			if finding := i.Inspect([]byte(value)); finding != nil {
				finding.Message = "sensitive response header matched: " + name
				finding.Reason = "response_header"
				return finding, nil
			}
		}
	}
	if resp.Body == nil {
		return nil, nil
	}
	// A HEAD response carries no body to inspect, so there is nothing to fail
	// open or closed over. Reporting a coverage gap here would block requests
	// whose body never existed.
	if request != nil && request.Method == http.MethodHead {
		return nil, nil
	}
	resourceURL, tamperTarget := i.tamperResourceURL(request)
	if IsStreamingContentType(resp.Header.Get("Content-Type")) {
		if tamperTarget {
			return tamperUnavailableFinding(resourceURL, "streaming_response"), nil
		}
		// open preserves the pre-policy behaviour: streaming bodies are never
		// buffered, so the coverage gap is not reported at all.
		if i.FailMode() == config.ResponseFailModeOpen {
			return nil, nil
		}
		return i.incompleteFinding("streaming_response"), nil
	}
	limit := i.maxBody
	if limit <= 0 {
		limit = 1 << 20
	}
	reservation := &inspectionReservation{}
	defer func() { reservation.release(reservation.held) }()
	originalBody := resp.Body
	// Read transfer-encoded bytes; keep them for the client.
	raw, err := readInspectionBytes(originalBody, limit+1, resp.ContentLength, reservation)
	if errors.Is(err, errInspectionMemory) {
		if reservation.replayProbe {
			originalBody = replayThenClose(reservation.probe[:], originalBody)
		}
		resp.Body = replayThenClose(raw, originalBody)
		if tamperTarget {
			return tamperUnavailableFinding(resourceURL, "memory_budget"), nil
		}
		return i.incompleteFinding("memory_budget"), nil
	}
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		resp.Body = replayThenClose(raw, originalBody)
		if tamperTarget {
			return tamperUnavailableFinding(resourceURL, "size_limit"), nil
		}
		return i.incompleteFinding("size_limit"), nil
	}
	originalBody.Close()
	resp.Body = io.NopCloser(newReplayReader(raw))
	resp.ContentLength = int64(len(raw))
	resp.Header.Set("Content-Length", strconv.Itoa(len(raw)))

	inspectBody := raw
	complete := true
	encoding := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if encoding != "" && encoding != "identity" {
		plain, decodedComplete, derr := decodeResponseContent(raw, encoding, limit, reservation)
		if derr != nil {
			if errors.Is(derr, errInspectionMemory) {
				if tamperTarget {
					return tamperUnavailableFinding(resourceURL, "memory_budget"), nil
				}
				return i.incompleteFinding("memory_budget"), nil
			}
			if tamperTarget {
				return tamperUnavailableFinding(resourceURL, "unsupported_encoding"), nil
			}
			return i.incompleteFinding("unsupported_or_invalid_encoding"), nil
		}
		inspectBody = plain
		complete = decodedComplete
	}
	if int64(len(inspectBody)) > limit {
		inspectBody = inspectBody[:limit]
		complete = false
	}
	if tamperTarget {
		if !complete {
			return tamperUnavailableFinding(resourceURL, "size_limit"), nil
		}
		drift, err := i.verifier.Compare(resourceURL, inspectBody)
		if err != nil {
			return nil, err
		}
		if drift.Changed {
			return &Finding{
				Pattern: resourceURL, Message: "response differs from authenticated tamper snapshot",
				DetectorID: "protection.tamper", Category: "tamper", Severity: "critical", Reason: drift.Reason,
			}, nil
		}
	}
	if !complete {
		return i.incompleteFinding("size_limit"), nil
	}
	return i.Inspect(inspectBody), nil
}

// incompleteFinding reports a coverage gap under the site's fail mode. The gap
// itself is not evidence of sensitive data, but it is also not evidence of
// absence, so the policy — not the detector — decides what happens next:
//
//	closed  - carry a block action; the proxy withholds the body
//	observe - carry a log action; the proxy delivers it and records the gap
//	open    - carry no action; the proxy keeps its historical log-only path
func (i *Inspector) incompleteFinding(reason string) *Finding {
	finding := &Finding{
		Message: "response inspection incomplete", DetectorID: "response.inspector",
		Category: "response", Severity: "high", Reason: reason,
		Incomplete: true, FailMode: i.FailMode(),
	}
	switch finding.FailMode {
	case config.ResponseFailModeClosed:
		finding.Action = engine.ActionBlock.String()
	case config.ResponseFailModeObserve:
		finding.Action = engine.ActionLog.String()
	}
	return finding
}

// InspectCaptured applies the same inline checks to an in-memory cache hit.
func (i *Inspector) InspectCaptured(request *http.Request, header http.Header, body []byte) (*Finding, error) {
	resp := &http.Response{
		Header: header.Clone(), Body: io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)), Request: request,
	}
	return i.InspectHTTPForRequest(resp, request)
}

// HasTamperSnapshot reports whether this public request maps to an exact
// response baseline. Callers use it to keep buffering enabled until inspection
// has completed.
func (i *Inspector) HasTamperSnapshot(request *http.Request) bool {
	_, ok := i.tamperResourceURL(request)
	return ok
}

func (i *Inspector) tamperResourceURL(request *http.Request) (string, bool) {
	if i == nil || i.verifier == nil || !i.verifier.Enabled() || request == nil || request.URL == nil || request.Method != http.MethodGet {
		return "", false
	}
	relative := request.URL.RequestURI()
	if i.verifier.HasSnapshot(relative) {
		return relative, true
	}
	scheme := request.URL.Scheme
	if scheme == "" {
		scheme = "http"
		if request.TLS != nil {
			scheme = "https"
		}
	}
	host := request.Host
	if host == "" {
		host = request.URL.Host
	}
	if host != "" {
		absolute := scheme + "://" + host + relative
		if i.verifier.HasSnapshot(absolute) {
			return absolute, true
		}
	}
	return "", false
}

func tamperUnavailableFinding(resourceURL, reason string) *Finding {
	return &Finding{
		Pattern: resourceURL, Message: "authenticated tamper snapshot could not be verified",
		DetectorID: "protection.tamper", Category: "tamper", Severity: "high", Reason: reason,
	}
}

// IsStreamingContentType identifies responses that must not be fully buffered.
func IsStreamingContentType(contentType string) bool {
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	return mediaType == "text/event-stream" ||
		mediaType == "multipart/x-mixed-replace" ||
		strings.HasPrefix(mediaType, "application/grpc") ||
		strings.HasPrefix(mediaType, "audio/") ||
		strings.HasPrefix(mediaType, "video/")
}

func decodeResponseContent(raw []byte, encoding string, maxPlain int64, reservation *inspectionReservation) ([]byte, bool, error) {
	if strings.Contains(encoding, ",") {
		return nil, false, fmt.Errorf("multi-layer content-encoding")
	}
	var reader io.Reader
	switch encoding {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, false, err
		}
		defer gr.Close()
		reader = gr
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(raw))
		defer fr.Close()
		reader = fr
	case "br":
		reader = brotli.NewReader(bytes.NewReader(raw))
	default:
		return nil, false, fmt.Errorf("unsupported content-encoding %q", encoding)
	}
	limit := maxPlain
	if ratioCap := int64(len(raw)) * maxDecompressionRatio; ratioCap > 0 && ratioCap < limit {
		limit = ratioCap
	}
	plain, err := readInspectionBytes(reader, limit+1, 0, reservation)
	if err != nil {
		return nil, false, err
	}
	if int64(len(plain)) > limit {
		return plain[:limit], false, nil
	}
	return plain, true, nil
}

type replayReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r replayReadCloser) Close() error {
	return r.closer.Close()
}

func replayThenClose(prefix []byte, rest io.ReadCloser) io.ReadCloser {
	return replayReadCloser{
		Reader: io.MultiReader(bytes.NewReader(prefix), rest),
		closer: rest,
	}
}

// php2shellCookieFinding detects the memory-disclosure artifact produced when a
// corrupted PHP worker leaks heap bytes into a PHPSESSID response cookie. Normal
// PHP session IDs are short alphanumeric values; a large or heavily
// percent-encoded value is a high-confidence signal. This check is header-only
// so it runs before any response body buffering.
func php2shellCookieFinding(setCookie string) *Finding {
	lower := strings.ToLower(setCookie)
	idx := strings.Index(lower, "phpsessid=")
	if idx < 0 {
		return nil
	}
	value := strings.TrimSpace(setCookie[idx+len("phpsessid="):])
	if cut := strings.IndexAny(value, ";,"); cut >= 0 {
		value = value[:cut]
	}
	value = strings.TrimSpace(value)
	if len(value) < 256 {
		return nil
	}
	encoded := strings.Count(value, "%")
	return &Finding{
		Pattern:    "PHPSESSID length=" + strconv.Itoa(len(value)) + " encoded=" + strconv.Itoa(encoded),
		Message:    "oversized PHPSESSID response cookie indicates PHP worker memory disclosure",
		DetectorID: "response.php2shell",
		Category:   "rce",
		Severity:   "critical",
		Reason:     "php2shell_memory_disclosure",
	}
}
