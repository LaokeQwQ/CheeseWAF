package captcha

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	mrand "math/rand"
	"strings"
	"time"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

type SliderChallenge struct {
	Width      int    `json:"width"`
	Height     int    `json:"height"`
	PieceSize  int    `json:"piece_size"`
	TrackWidth int    `json:"track_width"`
	TargetY    int    `json:"target_y"`
	Tolerance  int    `json:"tolerance"`
	MinDragMS  int    `json:"min_drag_ms"`
	Image      string `json:"image"`
	Piece      string `json:"piece,omitempty"`
	Token      string `json:"token"`
	ExpiresAt  string `json:"expires_at,omitempty"`
}

type SliderPayload struct {
	Token  string `json:"token"`
	X      int    `json:"x"`
	DragMS int    `json:"drag_ms"`
	Track  string `json:"track,omitempty"`
}

type SliderOptions struct {
	Secret    string
	Purpose   string
	ClientKey string
	Path      string
	TTL       time.Duration
	Width     int
	Height    int
	PieceSize int
	Tolerance int
	MinDrag   time.Duration
	Now       func() time.Time
}

type sliderTokenPayload struct {
	Purpose   string `json:"purpose"`
	ClientKey string `json:"client_key"`
	Path      string `json:"path"`
	TargetX   int    `json:"target_x"`
	TargetY   int    `json:"target_y"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	PieceSize int    `json:"piece_size"`
	Tolerance int    `json:"tolerance"`
	MinDragMS int    `json:"min_drag_ms"`
	Expires   int64  `json:"expires"`
	Nonce     string `json:"nonce"`
}

const (
	sliderCaptchaImageScale = 2
	sliderEdgeMargin        = 18
	sliderMaxWidth          = 640
	sliderMaxHeight         = 360
)

const (
	sliderMaxTokenEncodedBytes = 4096
	sliderMaxTokenDecodedBytes = 3072
	sliderMaxTrackBytes        = 4096
)

// Neighbours in this ring are visually distinct and may appear together.
// Pairing in either direction gives each shape the same two possible partners.
var sliderShapePool = [...]imageengine.ShapeKind{
	imageengine.ShapeCircle,
	imageengine.ShapeSquare,
	imageengine.ShapeTriangle,
	imageengine.ShapeShield,
	imageengine.ShapePuzzle,
	imageengine.ShapeTrapezoid,
	imageengine.ShapeDiamond,
}

func NewSliderChallenge(opts SliderOptions) (SliderChallenge, error) {
	opts = normalizeSliderOptions(opts)
	if strings.TrimSpace(opts.Secret) == "" {
		return SliderChallenge{}, fmt.Errorf("captcha slider secret is required")
	}
	minX := opts.PieceSize + sliderEdgeMargin
	maxX := opts.Width - opts.PieceSize - sliderEdgeMargin
	targetX, err := randomInt(minX, maxX)
	if err != nil {
		return SliderChallenge{}, err
	}
	if opts.Height <= opts.PieceSize {
		return SliderChallenge{}, imageengine.ErrInvalidDimensions
	}
	// Short layouts can have 21–35px of total vertical clearance.
	minY := minInt(sliderEdgeMargin, (opts.Height-opts.PieceSize)/2)
	maxY := opts.Height - opts.PieceSize - minY
	targetY, err := randomInt(minY, maxY)
	if err != nil {
		return SliderChallenge{}, err
	}
	expires := opts.now().Add(opts.TTL)
	nonce, err := randomToken(16)
	if err != nil {
		return SliderChallenge{}, err
	}
	token, err := sealSliderToken(opts, sliderTokenPayload{
		Purpose:   opts.Purpose,
		ClientKey: opts.ClientKey,
		Path:      opts.Path,
		TargetX:   targetX,
		TargetY:   targetY,
		Width:     opts.Width,
		Height:    opts.Height,
		PieceSize: opts.PieceSize,
		Tolerance: opts.Tolerance,
		MinDragMS: int(opts.MinDrag / time.Millisecond),
		Expires:   expires.Unix(),
		Nonce:     nonce,
	})
	if err != nil {
		return SliderChallenge{}, err
	}
	imageURL, pieceURL, err := renderSliderAssets(opts.Width, opts.Height, opts.PieceSize, targetX, targetY, nonce)
	if err != nil {
		return SliderChallenge{}, err
	}
	return SliderChallenge{
		Width:      opts.Width,
		Height:     opts.Height,
		PieceSize:  opts.PieceSize,
		TrackWidth: opts.Width - opts.PieceSize,
		TargetY:    targetY,
		Tolerance:  opts.Tolerance,
		MinDragMS:  int(opts.MinDrag / time.Millisecond),
		Image:      imageURL,
		Piece:      pieceURL,
		Token:      token,
		ExpiresAt:  expires.UTC().Format(time.RFC3339),
	}, nil
}

// ValidSliderTiming compares the claimed gesture to time measured by the
// server's single-use challenge store. It does not require mouse motion.
func ValidSliderTiming(age, minimum time.Duration, dragMS int) bool {
	return age >= minimum && dragMS > 0 && int64(dragMS) <= age.Milliseconds()+250
}

func VerifySlider(opts SliderOptions, payload SliderPayload) bool {
	opts = normalizeSliderOptions(opts)
	if strings.TrimSpace(opts.Secret) == "" {
		return false
	}
	if len(payload.Token) > sliderMaxTokenEncodedBytes || len(payload.Track) > sliderMaxTrackBytes || strings.TrimSpace(payload.Token) == "" || payload.X < 0 {
		return false
	}
	token, ok := openSliderToken(opts, payload.Token)
	if !ok {
		return false
	}
	if token.Purpose != opts.Purpose || token.ClientKey != opts.ClientKey || token.Path != opts.Path {
		return false
	}
	if token.Expires <= opts.now().Unix() {
		return false
	}
	if token.Width != opts.Width || token.Height != opts.Height || token.PieceSize != opts.PieceSize {
		return false
	}
	if token.Tolerance != opts.Tolerance || token.MinDragMS != int(opts.MinDrag/time.Millisecond) ||
		payload.DragMS < token.MinDragMS || int64(payload.DragMS) > opts.TTL.Milliseconds() ||
		payload.X > token.Width-token.PieceSize {
		return false
	}
	delta := payload.X - token.TargetX
	if delta < 0 {
		delta = -delta
	}
	return delta <= token.Tolerance && verifySliderTrack(payload.Track, payload.X, payload.DragMS, token.Width-token.PieceSize)
}

func normalizeSliderOptions(opts SliderOptions) SliderOptions {
	if opts.Purpose == "" {
		opts.Purpose = "captcha-slider"
	}
	if opts.TTL <= 0 {
		opts.TTL = 2 * time.Minute
	}
	if opts.Width <= 0 {
		opts.Width = 320
	}
	if opts.Height <= 0 {
		opts.Height = 150
	}
	if opts.PieceSize <= 0 {
		opts.PieceSize = 42
	}
	if opts.Tolerance <= 0 {
		opts.Tolerance = 6
	}
	if opts.MinDrag <= 0 {
		opts.MinDrag = 450 * time.Millisecond
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return opts
}

func (opts SliderOptions) now() time.Time {
	if opts.Now == nil {
		return time.Now()
	}
	return opts.Now()
}

func sealSliderToken(opts SliderOptions, payload sliderTokenPayload) (string, error) {
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(sliderKey(opts.Secret))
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
	ciphertext := gcm.Seal(nil, nonce, plain, []byte(sliderAAD(opts)))
	raw := append(nonce, ciphertext...)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func openSliderToken(opts SliderOptions, raw string) (sliderTokenPayload, bool) {
	if len(raw) == 0 || len(raw) > sliderMaxTokenEncodedBytes || base64.RawURLEncoding.DecodedLen(len(raw)) > sliderMaxTokenDecodedBytes {
		return sliderTokenPayload{}, false
	}
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(data) > sliderMaxTokenDecodedBytes {
		return sliderTokenPayload{}, false
	}
	block, err := aes.NewCipher(sliderKey(opts.Secret))
	if err != nil {
		return sliderTokenPayload{}, false
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(data) <= gcm.NonceSize() {
		return sliderTokenPayload{}, false
	}
	nonce := data[:gcm.NonceSize()]
	ciphertext := data[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, []byte(sliderAAD(opts)))
	if err != nil {
		return sliderTokenPayload{}, false
	}
	var payload sliderTokenPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return sliderTokenPayload{}, false
	}
	return payload, true
}

func sliderKey(secret string) []byte {
	sum := sha256.Sum256([]byte("cheesewaf-slider-v1\n" + secret))
	return sum[:]
}

func sliderAAD(opts SliderOptions) string {
	return strings.Join([]string{opts.Purpose, opts.ClientKey, opts.Path}, "\n")
}

func renderSliderAssets(width, height, pieceSize, targetX, targetY int, nonce string) (string, string, error) {
	// Validate in logical pixels before allocating the 2x raster. These are
	// the same upper bounds as the login and public slider configurations.
	if width <= 0 || width > sliderMaxWidth || height <= 0 || height > sliderMaxHeight || pieceSize <= 0 || pieceSize > minInt(width, height) || pieceSize > 96 {
		return "", "", imageengine.ErrInvalidDimensions
	}
	const scale = sliderCaptchaImageScale
	physicalWidth := width * scale
	physicalHeight := height * scale
	seed := int64(0)
	for _, b := range hmacHash("slider-image", nonce)[:8] {
		seed = (seed << 8) | int64(b)
	}
	rng := mrand.New(mrand.NewSource(seed))
	base := image.NewRGBA(image.Rect(0, 0, physicalWidth, physicalHeight))
	shapeIndex := rng.Intn(len(sliderShapePool))
	paintScene(base, rng, rng.Intn(len(scenePainters)), 0)
	return renderSliderShapeAssets(base, pieceSize, targetX, targetY, shapeIndex, rng)
}

// sliderAlternateSlot places at most one distinct cutout on the same row.
// Use the same logical-pixel grid and margins as the movable piece. A circular
// offset keeps both positions equally distributed even next to a margin.
func sliderAlternateSlot(width, pieceSize, targetX, shapeIndex int, rng *mrand.Rand) (x, index int, ok bool) {
	first := pieceSize + sliderEdgeMargin
	span := width - pieceSize - sliderEdgeMargin - first + 1
	separation := pieceSize + max(12, pieceSize/3)
	// Skip crowded layouts and pieces that become too small at a 320px display width.
	if pieceSize < 32 || width > 10*pieceSize || span < 2*separation {
		return 0, 0, false
	}
	offset := separation + rng.Intn(span-2*separation+1)
	direction := 2*rng.Intn(2) - 1
	x = first + (targetX-first+offset)%span
	index = (shapeIndex + direction + len(sliderShapePool)) % len(sliderShapePool)
	return x, index, true
}

// The freshly generated background is owned by this call. All input positions
// are logical pixels; only the raster operations use the higher resolution.
func renderSliderShapeAssets(base *image.RGBA, pieceSize, targetX, targetY, shapeIndex int, rng *mrand.Rand) (string, string, error) {
	const scale = sliderCaptchaImageScale
	side := pieceSize * scale
	padding := maxInt(6, side/9)
	strokeWidth := minInt(padding, maxInt(3, side/21))
	limits := imageengine.Limits{MaxWidth: sliderMaxWidth * scale, MaxHeight: sliderMaxHeight * scale}
	newMask := func(index int) (*imageengine.ShapeMask, error) {
		return imageengine.NewTiltedShapeMask(sliderShapePool[index], side, padding, rng.Intn(25)-12, limits)
	}
	mask, err := newMask(shapeIndex)
	if err != nil {
		return "", "", err
	}
	at := image.Pt(targetX*scale, targetY*scale)
	piece, err := imageengine.ExtractPiece(base, at, mask)
	if err != nil {
		return "", "", err
	}

	// Solid recesses keep the puzzle texture on the movable piece only.
	// Share one high-contrast treatment across the entire challenge.
	fill := color.RGBA{R: uint8(11 + rng.Intn(23)), G: uint8(21 + rng.Intn(19)), B: uint8(42 + rng.Intn(29)), A: 255}
	stroke := color.RGBA{R: uint8(225 + rng.Intn(31)), G: uint8(238 + rng.Intn(18)), B: 255, A: 255}
	if err := imageengine.DrawSlot(piece, image.Point{}, mask, color.Transparent, stroke, strokeWidth); err != nil {
		return "", "", err
	}
	if err := imageengine.DrawSlot(base, at, mask, fill, stroke, strokeWidth); err != nil {
		return "", "", err
	}
	if x, index, ok := sliderAlternateSlot(base.Bounds().Dx()/scale, pieceSize, targetX, shapeIndex, rng); ok {
		other, err := newMask(index)
		if err != nil {
			return "", "", err
		}
		if err := imageengine.DrawSlot(base, image.Pt(x*scale, at.Y), other, fill, stroke, strokeWidth); err != nil {
			return "", "", err
		}
	}
	imageURL, err := imageengine.FastPNGDataURI(base, limits)
	if err != nil {
		return "", "", err
	}
	pieceURL, err := imageengine.PNGDataURI(piece, limits)
	if err != nil {
		return "", "", err
	}
	return imageURL, pieceURL, nil
}

func verifySliderTrack(raw string, finalX, dragMS, travel int) bool {
	if len(raw) == 0 || len(raw) > sliderMaxTrackBytes || dragMS <= 0 || travel <= 0 {
		return false
	}
	var points []sliderTrackPoint
	if err := json.Unmarshal([]byte(raw), &points); err != nil || len(points) < 3 || len(points) > 128 {
		return false
	}
	// Validate ranges before any coordinate subtraction. Keyboard input may
	// start away from zero and need not carry a pointer Y coordinate.
	first, last := points[0], points[len(points)-1]
	if first.Type != "down" || first.T != 0 || last.Type != "up" || last.T <= 0 ||
		int64(last.T) > int64(dragMS)+250 || last.T < dragMS-250 {
		return false
	}
	distinctX := make(map[int]struct{}, len(points))
	for i, point := range points {
		if point.X < 0 || point.X > travel || point.Y < -2048 || point.Y > 4096 {
			return false
		}
		if i > 0 {
			prev := points[i-1]
			if i < len(points)-1 && point.Type != "move" {
				return false
			}
			if point.T < prev.T || abs(point.X-prev.X) > 220 || abs(point.Y-prev.Y) > 180 {
				return false
			}
		}
		distinctX[point.X] = struct{}{}
	}
	return len(distinctX) >= 3 && abs(last.X-finalX) <= 3
}

type sliderTrackPoint struct {
	X    int    `json:"x"`
	Y    int    `json:"y"`
	T    int    `json:"t"`
	Type string `json:"type"`
}

func drawLine(img *image.RGBA, x0, y0, x1, y1 int, c color.RGBA) {
	dx := abs(x1 - x0)
	dy := -abs(y1 - y0)
	sx := -1
	if x0 < x1 {
		sx = 1
	}
	sy := -1
	if y0 < y1 {
		sy = 1
	}
	err := dx + dy
	for {
		if inside(img, x0, y0) {
			over(img, x0, y0, c)
		}
		if x0 == x1 && y0 == y1 {
			return
		}
		e2 := 2 * err
		if e2 >= dy {
			err += dy
			x0 += sx
		}
		if e2 <= dx {
			err += dx
			y0 += sy
		}
	}
}

func drawCircle(img *image.RGBA, cx, cy, radius int, c color.RGBA) {
	rr := radius * radius
	for y := cy - radius; y <= cy+radius; y++ {
		for x := cx - radius; x <= cx+radius; x++ {
			if inside(img, x, y) && (x-cx)*(x-cx)+(y-cy)*(y-cy) <= rr {
				over(img, x, y, c)
			}
		}
	}
}

func blend(a, b color.RGBA, t float64, noise int) color.RGBA {
	mix := func(x, y uint8) uint8 {
		v := int(float64(x)*(1-t)+float64(y)*t) + noise
		if v < 0 {
			v = 0
		}
		if v > 255 {
			v = 255
		}
		return uint8(v)
	}
	return color.RGBA{R: mix(a.R, b.R), G: mix(a.G, b.G), B: mix(a.B, b.B), A: 255}
}

func over(img *image.RGBA, x, y int, fg color.RGBA) {
	if !inside(img, x, y) {
		return
	}
	bg := img.RGBAAt(x, y)
	alpha := float64(fg.A) / 255
	img.SetRGBA(x, y, color.RGBA{
		R: uint8(float64(fg.R)*alpha + float64(bg.R)*(1-alpha)),
		G: uint8(float64(fg.G)*alpha + float64(bg.G)*(1-alpha)),
		B: uint8(float64(fg.B)*alpha + float64(bg.B)*(1-alpha)),
		A: 255,
	})
}

func inside(img *image.RGBA, x, y int) bool {
	bounds := img.Bounds()
	return x >= bounds.Min.X && x < bounds.Max.X && y >= bounds.Min.Y && y < bounds.Max.Y
}

func hmacHash(key, value string) []byte {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(value))
	return mac.Sum(nil)
}

func randomInt(min, max int) (int, error) {
	if max < min {
		return 0, fmt.Errorf("invalid random range")
	}
	// A centered piece can have exactly one legal row. randomNumber(0)
	// selects its own default range instead of returning zero.
	if min == max {
		return min, nil
	}
	n, err := randomNumber(max - min)
	if err != nil {
		return 0, err
	}
	return min + n, nil
}

func abs(value int) int {
	if value < 0 {
		return -value
	}
	return value
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
