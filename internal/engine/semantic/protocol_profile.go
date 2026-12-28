package semantic

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/LaokeQwQ/CheeseWAF/internal/engine"
)

// semanticProtocolProfile is the bounded protocol vocabulary learned from the
// 2026 control corpus. It is intentionally descriptive: it selects safe input
// normalization and never changes a detection decision by itself.
type semanticProtocolProfile struct {
	Family    string
	Transport string
	BodyKind  string
}

func classifySemanticProtocol(r *http.Request, body []byte) semanticProtocolProfile {
	profile := semanticProtocolProfile{Family: "rest", Transport: "http/1.1", BodyKind: "opaque"}
	if r == nil {
		return profile
	}
	if r.ProtoMajor == 3 || strings.EqualFold(r.Proto, "HTTP/3") || strings.EqualFold(r.Proto, "HTTP/3.0") {
		profile.Transport = "http/3"
	} else if r.ProtoMajor == 2 || strings.EqualFold(r.Proto, "HTTP/2") || strings.EqualFold(r.Proto, "HTTP/2.0") {
		profile.Transport = "http/2"
	}

	mediaType := semanticMediaType(r.Header.Get("Content-Type"))
	path := r.URL.Path
	for i := 0; i < len(path); i++ {
		if path[i] >= 'A' && path[i] <= 'Z' {
			path = strings.ToLower(path)
			break
		}
	}
	switch {
	case isWebSocketRequest(r) || path == "/ws" || strings.HasPrefix(path, "/ws/"):
		profile.Family, profile.BodyKind = "websocket", "message"
	case strings.HasPrefix(mediaType, "application/grpc"):
		profile.Family, profile.BodyKind = "grpc", "protobuf"
	case mediaType == "application/graphql" || graphqlPath(path):
		profile.Family, profile.BodyKind = "graphql", "document"
	case mediaType == "application/soap+xml" || soapEnvelopeCandidate(mediaType, body):
		profile.Family, profile.BodyKind = "soap", "xml"
	case mediaType == "multipart/form-data":
		profile.Family, profile.BodyKind = "multipart", "parts"
	case mediaType == "application/x-www-form-urlencoded":
		profile.Family, profile.BodyKind = "form", "fields"
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		profile.Family, profile.BodyKind = "json", "fields"
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(body) == 0 && staticPath(path):
		profile.Family, profile.BodyKind = "static", "none"
	}
	if profile.Family == "rest" && len(body) == 0 {
		profile.BodyKind = "none"
	}
	return profile
}

func semanticMediaType(header string) string {
	// Classification uses only the media type, even when parameters are
	// malformed. Body parsers still validate parameters independently.
	mediaType, _, _ := strings.Cut(header, ";")
	return strings.ToLower(strings.TrimSpace(mediaType))
}

func isWebSocketRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket")
}

func graphqlPath(path string) bool {
	if !strings.Contains(path, "graphql") {
		return false
	}
	for segment := range strings.SplitSeq(strings.Trim(path, "/"), "/") {
		if segment == "graphql" || strings.HasPrefix(segment, "graphql-") {
			return true
		}
	}
	return false
}

func soapEnvelope(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || len(trimmed) > maxInputRawBytes*maxCandidates {
		return false
	}
	if !bytes.HasPrefix(trimmed, []byte("<")) {
		return false
	}
	decoder := xml.NewDecoder(bytes.NewReader(trimmed))
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if start, ok := token.(xml.StartElement); ok {
			return strings.EqualFold(start.Name.Local, "Envelope")
		}
	}
}

func soapEnvelopeCandidate(mediaType string, body []byte) bool {
	if mediaType == "application/soap+xml" || mediaType == "text/xml" {
		return soapEnvelope(body)
	}
	if mediaType != "" {
		return false
	}
	trimmed := bytes.TrimSpace(body)
	return bytes.HasPrefix(trimmed, []byte("<")) && soapEnvelope(body)
}

func staticPath(path string) bool {
	for _, suffix := range []string{".css", ".csv", ".gif", ".html", ".ico", ".jpeg", ".jpg", ".js", ".json", ".map", ".pdf", ".png", ".svg", ".txt", ".webp", ".woff", ".woff2", ".xml", ".zip"} {
		if strings.HasSuffix(path, suffix) {
			return true
		}
	}
	return strings.HasPrefix(path, "/static/") || strings.HasPrefix(path, "/assets/")
}

func recordSemanticProtocolProfile(reqCtx *engine.RequestContext, profile semanticProtocolProfile) {
	if reqCtx == nil {
		return
	}
	// REST is the dominant hot path. Keep the profile available for protocol
	// traffic and debug traces without adding a metadata string allocation to
	// every ordinary request.
	if profile.Family == "rest" || profile.Family == "static" {
		return
	}
	if reqCtx.Metadata == nil {
		reqCtx.Metadata = map[string]any{}
	}
	metadata := reqCtx.Metadata
	// A compact string keeps the hot path observable without allocating a
	// nested map for every request. Consumers can split on '/' when needed.
	metadata["semantic_protocol_profile"] = profile.Family + "/" + profile.Transport + "/" + profile.BodyKind
}

// protocolBodyInputs adds protocol-specific structure while retaining a raw
// candidate for every opaque representation. It is bounded by the same input
// limits as the existing JSON and multipart walkers.
func protocolBodyInputs(r *http.Request, body []byte) ([]InputPoint, traversalStatus) {
	if r == nil {
		return nil, traversalStatus{}
	}
	return protocolBodyInputsForProfile(r, body, classifySemanticProtocol(r, body))
}

func protocolBodyInputsForProfile(r *http.Request, body []byte, profile semanticProtocolProfile) ([]InputPoint, traversalStatus) {
	var status traversalStatus
	if r == nil || len(body) == 0 {
		return nil, status
	}
	switch profile.Family {
	case "grpc":
		return grpcInputs(body)
	case "graphql":
		// A GraphQL path can carry either a document or a JSON request. Keep
		// variable names and their JSON source, not just the opaque document.
		inputs := []InputPoint{{Source: "body.graphql", Name: "document", Raw: clipRawBytes(body), Layers: rawLayersOnly}}
		if json.Valid(body) {
			inputs, status = appendJSONBodyInputs(body, inputs)
		}
		// If JSON fields cover the document, the walker accounts for any
		// individual clips. Otherwise the raw view is the only coverage.
		if len(inputs) == 1 && len(body) > maxInputRawBytes {
			status.mark(jsonRawClippedReason)
		}
		return inputs, status
	case "soap":
		return soapInputs(body)
	}
	return nil, status
}

const (
	maxSOAPDepth     = 64
	maxSOAPNodes     = 4096
	maxSOAPNameBytes = 1024
)

func soapInputs(body []byte) ([]InputPoint, traversalStatus) {
	var status traversalStatus
	inputs := make([]InputPoint, 0, 8)
	inputs = append(inputs, InputPoint{Source: "body.soap.raw", Name: "envelope", Raw: clipRawBytes(body), Layers: rawLayersOnly})
	emit := func(name, text string) bool {
		// Reaching the cap is not loss until another value is encountered.
		if len(inputs) >= maxCandidates {
			status.mark(bodyInputLimitReason)
			return false
		}
		if len(text) > maxInputRawBytes {
			status.mark(jsonRawClippedReason)
		}
		inputs = append(inputs, InputPoint{Source: "body.soap", Name: name, Raw: clipRaw(text), Layers: rawLayersOnly})
		return true
	}

	decoder := xml.NewDecoder(bytes.NewReader(body))
	// Maintain a single bounded path. Only emitted fields copy its bytes.
	var path []byte
	var offsets []int
	nodes := 0
	for {
		token, err := decoder.Token()
		if err != nil {
			// Opaque XML fragments rely on the raw fallback. A large envelope
			// alone need not be incomplete if its fields were covered in full.
			if len(body) > maxInputRawBytes && (err != io.EOF || len(inputs) == 1) {
				status.mark(jsonRawClippedReason)
			}
			return inputs, status
		}
		// Closing tags do not represent additional nodes. Count all other
		// tokens (including comments and whitespace) and attribute nodes.
		if _, closing := token.(xml.EndElement); !closing {
			nodes++
		}
		if start, ok := token.(xml.StartElement); ok {
			nodes += len(start.Attr)
		}
		if nodes > maxSOAPNodes {
			status.mark("soap_node_limit")
			return inputs, status
		}
		switch value := token.(type) {
		case xml.StartElement:
			if len(offsets) >= maxSOAPDepth {
				status.mark("soap_depth_limit")
				return inputs, status
			}
			offsets = append(offsets, len(path))
			if len(path) != 0 {
				path = append(path, '.')
			}
			if len(path)+len(value.Name.Local) > maxSOAPNameBytes {
				status.mark("soap_name_limit")
				return inputs, status
			}
			path = append(path, value.Name.Local...)
			for _, attr := range value.Attr {
				if strings.TrimSpace(attr.Value) == "" {
					continue
				}
				if len(path)+2+len(attr.Name.Local) > maxSOAPNameBytes {
					status.mark("soap_name_limit")
					return inputs, status
				}
				if !emit(string(path)+".@"+attr.Name.Local, attr.Value) {
					return inputs, status
				}
			}
		case xml.CharData:
			text := strings.TrimSpace(string(value))
			if text != "" && len(path) > 0 && !emit(string(path), text) {
				return inputs, status
			}
		case xml.EndElement:
			if n := len(offsets); n > 0 {
				path = path[:offsets[n-1]]
				offsets = offsets[:n-1]
			}
		}
	}
}

// A single protobuf message can contain many more fields than the final
// candidate limit. Keep at most maxCandidates in each of four sets:
// the head, tail, highest-priority middle fields and first distinct middle
// values. Merge by wire order, keeping the raw envelope first. The last
// two sets are allocated only for frames that already exceed the budget.
type grpcFieldBuffer struct {
	head, tail         []InputPoint
	priority, distinct []rankedInput
	scores             map[grpcFieldKey]int
	displaced          int
	needsRaw           bool
	overflow           bool
}

type grpcFieldKey struct{ name, raw string }

func (b *grpcFieldBuffer) add(input InputPoint) {
	if len(b.head) < maxCandidates {
		b.head = append(b.head, input)
		return
	}
	b.overflow = true
	if len(b.tail) < maxCandidates {
		b.tail = append(b.tail, input)
		return
	}
	i := b.displaced % maxCandidates
	old := b.tail[i]
	b.tail[i] = input
	b.displaced++
	// Keep stable priority ties, but don't let repeats of the same
	// high-priority tag crowd out all the distinct ordinary values.
	key := grpcFieldKey{old.Name, old.Raw}
	score, ok := b.scores[key]
	if !ok {
		score = inputCoverageScore(old)
		if len(b.distinct) < maxCandidates {
			if b.scores == nil {
				b.scores = make(map[grpcFieldKey]int)
			}
			b.scores[key] = score
			b.distinct = append(b.distinct, rankedInput{input: old, position: b.displaced})
		}
	}
	if score > 0 {
		b.priority = retainRanked(b.priority, rankedInput{input: old, score: score, position: b.displaced})
	}
}

func (b *grpcFieldBuffer) points() []InputPoint {
	if len(b.tail) == 0 {
		return b.head
	}
	middle := append(b.distinct, b.priority...)
	sort.Slice(middle, func(i, j int) bool { return middle[i].position < middle[j].position })
	out := make([]InputPoint, 0, len(b.head)+len(middle)+len(b.tail))
	out = append(out, b.head...)
	for i, v := range middle {
		if i == 0 || v.position != middle[i-1].position {
			out = append(out, v.input)
		}
	}
	start := b.displaced % maxCandidates
	out = append(out, b.tail[start:]...)
	return append(out, b.tail[:start]...)
}

func grpcInputs(body []byte) ([]InputPoint, traversalStatus) {
	var status, parseStatus traversalStatus
	var inputs grpcFieldBuffer
	rawClipped := len(body) > maxInputRawBytes
	inputs.add(InputPoint{Source: "body.grpc.raw", Name: "message", Raw: clipRawBytes(body), Layers: rawLayersOnly})
	// Protobuf schemas are application-specific. A frame that cannot be walked
	// remains opaque, not an incomplete HTTP body read. Validate the entire
	// envelope first so a malformed tail still falls back to the original
	// unframed body, without allocating a descriptor for every frame.
	if !validGRPCFrames(body) {
		protobufStringInputs(body, "frame_0", 0, &inputs, &parseStatus)
	} else {
		for i := 0; len(body) > 0 && !inputs.overflow; i++ {
			n := int(binary.BigEndian.Uint32(body[1:5])) // bounded by validGRPCFrames
			if n != 0 {
				var prefix string
				if len(inputs.head) < maxCandidates {
					prefix = fmt.Sprintf("frame_%d", i)
				}
				protobufStringInputs(body[5:5+n], prefix, 0, &inputs, &parseStatus)
			}
			body = body[5+n:]
		}
	}
	if inputs.overflow {
		status.mark(bodyInputLimitReason)
	}
	if rawClipped && (len(inputs.head) == 1 || inputs.needsRaw || parseStatus.omitted) {
		status.mark(jsonRawClippedReason)
	}
	return inputs.points(), status
}

func validGRPCFrames(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	for len(body) > 0 {
		if len(body) < 5 || body[0] > 1 {
			return false
		}
		n := int(binary.BigEndian.Uint32(body[1:5]))
		if n < 0 || n > len(body)-5 {
			return false
		}
		body = body[5+n:]
	}
	return true
}

func protobufStringInputs(raw []byte, prefix string, depth int, inputs *grpcFieldBuffer, status *traversalStatus) {
	if depth > 2 {
		return
	}
	// A frame that starts at capacity may contain only scalars or blanks.
	// Check for an actual extra string, but do not buffer another frame.
	// Within the last admitted frame keep sampling the tail as before.
	atCapacity := len(inputs.head) >= maxCandidates
	var lastField uint64
	var name, text string
	for offset := 0; offset < len(raw); {
		key, n, ok := readProtoVarint(raw[offset:])
		if !ok || key < 8 {
			status.mark("grpc_protobuf_parse_incomplete")
			return
		}
		offset += n
		field, wire := key>>3, key&7
		switch wire {
		case 0:
			_, n, ok = readProtoVarint(raw[offset:])
			if !ok {
				status.mark("grpc_protobuf_parse_incomplete")
				return
			}
			offset += n
		case 1:
			offset += 8
		case 2:
			length, n, ok := readProtoVarint(raw[offset:])
			// The comparison bounds the wire length by the remaining slice before
			// converting it to int; malformed frames fall back to the raw candidate.
			if !ok || length > uint64(len(raw)-offset-n) { // #nosec G115 -- bounded by remaining slice length
				status.mark("grpc_protobuf_parse_incomplete")
				return
			}
			offset += n
			value := raw[offset : offset+int(length)] // #nosec G115 -- bounded above
			offset += int(length)                     // #nosec G115 -- bounded above
			if len(value) == 0 {
				continue
			}
			if !utf8.Valid(value) || printableRatio(string(value)) < 0.7 {
				if depth == 0 {
					inputs.needsRaw = true
				}
				continue
			}
			if len(bytes.TrimSpace(value)) == 0 {
				continue
			}
			if atCapacity {
				inputs.overflow = true
				return
			}
			if field != lastField {
				lastField = field
				name = prefix + "." + strconv.FormatUint(field, 10)
			}
			if len(value) > maxInputRawBytes {
				inputs.needsRaw = true
			}
			if string(value) != text {
				text = clipRawBytes(value)
			}
			inputs.add(InputPoint{Source: "body.grpc", Name: name, Raw: text, Layers: rawLayersOnly})
			if len(inputs.head) < maxCandidates && depth < 2 && looksLikeProtoMessage(value) {
				// Nested interpretation is speculative: a plain string need not
				// itself parse as protobuf to be fully covered.
				protobufStringInputs(value, name, depth+1, inputs, nil)
			}
		case 5:
			offset += 4
		default:
			status.mark("grpc_protobuf_parse_incomplete")
			return
		}
		if offset > len(raw) {
			status.mark("grpc_protobuf_parse_incomplete")
			return
		}
	}
}

func readProtoVarint(raw []byte) (uint64, int, bool) {
	var value uint64
	for i, b := range raw {
		if i >= 10 {
			return 0, 0, false
		}
		value |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			return value, i + 1, true
		}
	}
	return 0, 0, false
}

func looksLikeProtoMessage(value []byte) bool {
	if len(value) < 2 || !utf8.Valid(value) {
		return false
	}
	return strings.ContainsAny(string(value), "{}<>=;$'\"") == false && printableRatio(string(value)) >= 0.85
}

func websocketMessage(reqCtx *engine.RequestContext) string {
	if reqCtx == nil || reqCtx.Metadata == nil {
		return ""
	}
	for _, key := range []string{"websocket_message", "ws_message", "semantic.websocket_message"} {
		value, ok := reqCtx.Metadata[key]
		if !ok {
			continue
		}
		switch typed := value.(type) {
		case string:
			return typed
		case []byte:
			return string(typed)
		}
	}
	return ""
}
