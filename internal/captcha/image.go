package captcha

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"math"
	mrand "math/rand"
	"strconv"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

type ImageChallenge struct {
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Length    int    `json:"length"`
	Image     string `json:"image"`
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

type ImagePayload struct {
	Token  string `json:"token"`
	Answer string `json:"answer"`
}

type ImageOptions struct {
	Secret    string
	Purpose   string
	ClientKey string
	Path      string
	TTL       time.Duration
	Width     int
	Height    int
	Length    int
	Now       func() time.Time
}

type imageTokenPayload struct {
	Purpose   string `json:"purpose"`
	ClientKey string `json:"client_key"`
	Path      string `json:"path"`
	Answer    string `json:"answer"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Length    int    `json:"length"`
	Expires   int64  `json:"expires"`
	Nonce     string `json:"nonce"`
}

const (
	imageMaxTokenEncodedBytes = 4096
	imageMaxTokenDecodedBytes = 3072
	imageMaxAnswerBytes       = 64
)

func NewImageChallenge(opts ImageOptions) (ImageChallenge, error) {
	opts = normalizeImageOptions(opts)
	if strings.TrimSpace(opts.Secret) == "" {
		return ImageChallenge{}, fmt.Errorf("captcha image secret is required")
	}
	answer, err := randomDigitCode(opts.Length)
	if err != nil {
		return ImageChallenge{}, err
	}
	nonce, err := randomToken(16)
	if err != nil {
		return ImageChallenge{}, err
	}
	expires := opts.now().Add(opts.TTL)
	token, err := sealImageToken(opts, imageTokenPayload{
		Purpose:   opts.Purpose,
		ClientKey: opts.ClientKey,
		Path:      opts.Path,
		Answer:    answer,
		Width:     opts.Width,
		Height:    opts.Height,
		Length:    opts.Length,
		Expires:   expires.Unix(),
		Nonce:     nonce,
	})
	if err != nil {
		return ImageChallenge{}, err
	}
	imageURL, err := renderImageCaptcha(opts.Width, opts.Height, answer, nonce)
	if err != nil {
		return ImageChallenge{}, err
	}
	return ImageChallenge{
		Width:     opts.Width,
		Height:    opts.Height,
		Length:    opts.Length,
		Image:     imageURL,
		Token:     token,
		ExpiresAt: expires.UTC().Format(time.RFC3339),
	}, nil
}

func RenderImageAudio(opts ImageOptions, token string) ([]byte, bool, error) {
	// Audio is an accessibility fallback, not an independent anti-automation
	// channel: the same sealed, context-bound challenge token and caller-side
	// rate/replay controls still gate it. The deliberately simple tone format
	// is an explicit usability/security tradeoff documented in the R2 report.
	opts = normalizeImageOptions(opts)
	if strings.TrimSpace(opts.Secret) == "" {
		return nil, false, nil
	}
	if len(token) == 0 || len(token) > imageMaxTokenEncodedBytes {
		return nil, false, nil
	}
	payload, ok := openImageToken(opts, token)
	if !ok {
		return nil, false, nil
	}
	if payload.Purpose != opts.Purpose || payload.ClientKey != opts.ClientKey || payload.Path != opts.Path {
		return nil, false, nil
	}
	if payload.Expires <= opts.now().Unix() {
		return nil, false, nil
	}
	if payload.Width != opts.Width || payload.Height != opts.Height || payload.Length != opts.Length {
		return nil, false, nil
	}
	data, err := renderDigitAudio(payload.Answer, payload.Nonce)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func VerifyImage(opts ImageOptions, payload ImagePayload) bool {
	opts = normalizeImageOptions(opts)
	if strings.TrimSpace(opts.Secret) == "" {
		return false
	}
	if len(payload.Token) > imageMaxTokenEncodedBytes || len(payload.Answer) > imageMaxAnswerBytes || strings.TrimSpace(payload.Token) == "" {
		return false
	}
	token, ok := openImageToken(opts, payload.Token)
	if !ok {
		return false
	}
	if token.Purpose != opts.Purpose || token.ClientKey != opts.ClientKey || token.Path != opts.Path {
		return false
	}
	if token.Expires <= opts.now().Unix() {
		return false
	}
	if token.Width != opts.Width || token.Height != opts.Height || token.Length != opts.Length {
		return false
	}
	answer := normalizeImageAnswer(payload.Answer)
	return hmac.Equal([]byte(answer), []byte(token.Answer))
}

func normalizeImageOptions(opts ImageOptions) ImageOptions {
	if opts.Purpose == "" {
		opts.Purpose = "captcha-image"
	}
	if opts.TTL <= 0 {
		opts.TTL = 2 * time.Minute
	}
	if opts.Width <= 0 {
		opts.Width = 220
	}
	if opts.Height <= 0 {
		opts.Height = 86
	}
	if opts.Length <= 0 {
		opts.Length = 4
	}
	if opts.Length < 4 {
		opts.Length = 4
	}
	if opts.Length > 8 {
		opts.Length = 8
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts
}

func (opts ImageOptions) now() time.Time {
	if opts.Now == nil {
		return time.Now()
	}
	return opts.Now()
}

func sealImageToken(opts ImageOptions, payload imageTokenPayload) (string, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(imageKey(opts.Secret))
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nil, nonce, plain, []byte(imageAAD(opts)))
	raw := append(nonce, ciphertext...)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func openImageToken(opts ImageOptions, raw string) (imageTokenPayload, bool) {
	if len(raw) == 0 || len(raw) > imageMaxTokenEncodedBytes || base64.RawURLEncoding.DecodedLen(len(raw)) > imageMaxTokenDecodedBytes {
		return imageTokenPayload{}, false
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(data) > imageMaxTokenDecodedBytes {
		return imageTokenPayload{}, false
	}
	block, err := aes.NewCipher(imageKey(opts.Secret))
	if err != nil {
		return imageTokenPayload{}, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(data) <= gcm.NonceSize() {
		return imageTokenPayload{}, false
	}
	plain, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], []byte(imageAAD(opts)))
	if err != nil {
		return imageTokenPayload{}, false
	}
	var payload imageTokenPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return imageTokenPayload{}, false
	}
	return payload, true
}

func imageKey(secret string) []byte {
	sum := sha256.Sum256([]byte("cheesewaf-image-v1\n" + secret))
	return sum[:]
}

func imageAAD(opts ImageOptions) string {
	return strings.Join([]string{opts.Purpose, opts.ClientKey, opts.Path}, "\n")
}

func randomDigitCode(length int) (string, error) {
	var b strings.Builder
	b.Grow(length)
	for i := 0; i < length; i++ {
		// Full digit alphabet 0-9 (not 1-9 only) raises brute-force cost.
		// randomNumber(n) returns 0..n inclusive, so n=9 yields 0..9.
		n, err := randomNumber(9)
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('0' + n))
	}
	return b.String(), nil
}

// ImageTokenAnswer decodes a sealed image challenge token for tests and diagnostics.
func ImageTokenAnswer(opts ImageOptions, token string) (string, bool) {
	payload, ok := openImageToken(opts, token)
	if !ok {
		return "", false
	}
	return payload.Answer, true
}

func normalizeImageAnswer(answer string) string {
	var b strings.Builder
	for _, r := range answer {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func renderImageCaptcha(width, height int, answer, nonce string) (string, error) {
	// Existing embedded callers also request compact cards. The public
	// configuration still requires at least 160 x 60.
	if width < 120 || width > 640 || height < 48 || height > 260 || len(answer) < 4 || len(answer) > 8 {
		return "", fmt.Errorf("captcha: invalid image dimensions or length")
	}
	seed := int64(0)
	for _, b := range hmacHash("image-captcha", nonce)[:8] {
		seed = (seed << 8) | int64(b)
	}
	rng := mrand.New(mrand.NewSource(seed))
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	paintScene(img, rng, rng.Intn(len(scenePainters)), 158)
	for i := 0; i < 12; i++ {
		drawLine(img, rng.Intn(width), rng.Intn(height), rng.Intn(width), rng.Intn(height),
			color.RGBA{R: 62, G: 98, B: 125, A: uint8(24 + rng.Intn(38))})
	}
	span := minInt(width-width/12, height*len(answer)*9/10)
	start := (width - span) / 2
	for i, r := range answer {
		cell := image.Rect(start+i*span/len(answer), 0, start+(i+1)*span/len(answer), height)
		c := color.RGBA{R: uint8(14 + rng.Intn(18)), G: uint8(23 + rng.Intn(20)), B: uint8(44 + rng.Intn(24)), A: 248}
		drawDigitNoisy(img, int(r-'0'), cell, c, rng)
	}
	// Keep foreground strokes translucent so the illustration stays legible.
	for i := 0; i < 7; i++ {
		drawLine(img, rng.Intn(width), rng.Intn(height), rng.Intn(width), rng.Intn(height), color.RGBA{
			R: uint8(90 + rng.Intn(80)), G: uint8(110 + rng.Intn(70)), B: uint8(120 + rng.Intn(60)), A: uint8(40 + rng.Intn(38)),
		})
	}
	for i := 0; i < 120; i++ {
		over(img, rng.Intn(width), rng.Intn(height), color.RGBA{R: uint8(rng.Intn(40)), G: uint8(rng.Intn(40)), B: uint8(rng.Intn(40)), A: uint8(40 + rng.Intn(80))})
	}
	return imageengine.PNGDataURI(img, imageengine.DefaultLimits())
}

// Keep each seven-segment glyph in its own reserved cell. Vary the anchor
// positions and stroke width, not the segment set that identifies the digit.
func drawDigitNoisy(img *image.RGBA, digit int, cell image.Rectangle, c color.RGBA, rng *mrand.Rand) {
	segments := [10][7]bool{
		{true, true, true, true, true, true, false},
		{false, true, true, false, false, false, false},
		{true, true, false, true, true, false, true},
		{true, true, true, true, false, false, true},
		{false, true, true, false, false, true, true},
		{true, false, true, true, false, true, true},
		{true, false, true, true, true, true, true},
		{true, true, true, false, false, false, false},
		{true, true, true, true, true, true, true},
		{true, true, true, true, false, true, true},
	}
	if digit < 0 || digit > 9 {
		return
	}

	height := minInt(3*cell.Dy()/4, 2*cell.Dx())
	height -= rng.Intn(1 + height/7)
	width := minInt(3*cell.Dx()/4, height*(44+rng.Intn(11))/100)
	radius := maxInt(1, height/(19+rng.Intn(6)))
	// Each endpoint, including its full stroke, fits inside the cell even
	// for eight digits in the minimum 160 x 60 image.
	side := (cell.Dx() - width) / 2
	drift := minInt(maxInt(0, side-1), height/12)
	shift := func() int { return rng.Intn(2*drift+1) - drift }
	tilt := rng.Intn(2*radius+1) - radius
	top := cell.Min.Y + (cell.Dy()-height)/2 + radius + shift()
	bottom := top + height - 2*radius - 1
	middle := (top+bottom)/2 + shift()
	row := func(y int) (image.Point, image.Point) {
		x := cell.Min.X + side + shift()
		left, right := x+radius, x+width-radius-1
		if digit == 1 {
			right = x + width/2
		}
		return image.Pt(left, y), image.Pt(right, y+tilt)
	}
	tl, tr := row(top)
	ml, mr := row(middle)
	bl, br := row(bottom)
	edges := [7][2]image.Point{{tl, tr}, {tr, mr}, {mr, br}, {bl, br}, {ml, bl}, {tl, ml}, {ml, mr}}
	for i, edge := range edges {
		if !segments[digit][i] {
			continue
		}
		a, b := edge[0], edge[1]
		dx, dy := 0, 1
		if abs(a.Y-b.Y) > abs(a.X-b.X) {
			dx, dy = 1, 0
		}
		for k := -radius; k <= radius; k++ {
			drawLine(img, a.X+k*dx, a.Y+k*dy, b.X+k*dx, b.Y+k*dy, c)
		}
		drawCircle(img, a.X, a.Y, radius, c)
		drawCircle(img, b.X, b.Y, radius, c)
	}
}

func renderDigitAudio(answer, nonce string) ([]byte, error) {
	const sampleRate = 8000
	seed := int64(0)
	for _, b := range hmacHash("image-audio", nonce)[:8] {
		seed = (seed << 8) | int64(b)
	}
	rng := mrand.New(mrand.NewSource(seed))
	var samples []int16
	appendSilence := func(ms int) {
		count := sampleRate * ms / 1000
		for i := 0; i < count; i++ {
			samples = append(samples, 0)
		}
	}
	appendTone := func(freqA, freqB float64, ms int, amp float64) {
		count := sampleRate * ms / 1000
		phaseB := rng.Float64() * math.Pi
		for i := 0; i < count; i++ {
			t := float64(i) / sampleRate
			envelope := 1.0
			if i < 80 {
				envelope = float64(i) / 80
			} else if remain := count - i; remain < 80 {
				envelope = float64(remain) / 80
			}
			noise := (rng.Float64()*2 - 1) * 0.07
			wave := math.Sin(2*math.Pi*freqA*t)*0.62 + math.Sin(2*math.Pi*freqB*t+phaseB)*0.38 + noise
			samples = append(samples, int16(wave*amp*envelope))
		}
	}
	appendSilence(280)
	for pos, r := range answer {
		n, _ := strconv.Atoi(string(r))
		base := 430.0 + float64(n)*37 + rng.Float64()*16
		appendTone(base, base*1.53, 220+rng.Intn(80), 9200)
		appendSilence(70 + rng.Intn(60))
		appendTone(base*0.74, base*1.91, 180+rng.Intn(70), 8200)
		if pos < len(answer)-1 {
			appendSilence(260 + rng.Intn(140))
		}
	}
	appendSilence(320)
	var buf bytes.Buffer
	if err := writeWAV(&buf, sampleRate, samples); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeWAV(buf *bytes.Buffer, sampleRate int, samples []int16) error {
	dataLen := uint32(len(samples) * 2)
	if _, err := buf.WriteString("RIFF"); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(36)+dataLen); err != nil {
		return err
	}
	if _, err := buf.WriteString("WAVEfmt "); err != nil {
		return err
	}
	for _, v := range []any{
		uint32(16), uint16(1), uint16(1), uint32(sampleRate), uint32(sampleRate * 2), uint16(2), uint16(16),
	} {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			return err
		}
	}
	if _, err := buf.WriteString("data"); err != nil {
		return err
	}
	if err := binary.Write(buf, binary.LittleEndian, dataLen); err != nil {
		return err
	}
	return binary.Write(buf, binary.LittleEndian, samples)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
