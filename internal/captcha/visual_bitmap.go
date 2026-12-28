package captcha

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"math"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

const (
	bitmapWidth     = 320
	bitmapHeight    = 180
	bitmapPieceSize = 64
)

// shapeSliderMaxTrackAngleDeg caps absolute tilt below 45° so the piece still
// mostly travels right while the user drags a horizontal range control.
const shapeSliderMaxTrackAngleDeg = 40

func populateBitmapShapeSlider(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	background, err := renderBitmapBackground(engine, bitmapWidth, bitmapHeight)
	if err != nil {
		return err
	}
	shapeIndex, err := behaviorRandomInt(opts.Rand, 0, len(sliderShapePool)-1)
	if err != nil {
		return err
	}
	makeMask := func(index int) (*imageengine.ShapeMask, error) {
		spin, err := behaviorRandomInt(opts.Rand, -12, 12)
		if err != nil {
			return nil, err
		}
		return imageengine.NewTiltedShapeMask(sliderShapePool[index], bitmapPieceSize, 7, spin, engine.Limits)
	}
	mask, err := makeMask(shapeIndex)
	if err != nil {
		return err
	}

	travel := bitmapWidth - bitmapPieceSize
	const margin = 12
	const firstX = bitmapPieceSize + 20
	const lastX = bitmapWidth - bitmapPieceSize - margin
	var targetX, targetY, startY, trackAngle int
	placed := false
	for attempt := 0; attempt < 32; attempt++ {
		tx, err := behaviorRandomInt(opts.Rand, firstX, lastX)
		if err != nil {
			return err
		}
		ty, err := behaviorRandomInt(opts.Rand, 18, bitmapHeight-bitmapPieceSize-18)
		if err != nil {
			return err
		}
		// Prefer non-zero tilt; keep a small fraction pure-horizontal for variety.
		angleMode, err := behaviorRandomInt(opts.Rand, 0, 9)
		if err != nil {
			return err
		}
		angle := 0
		if angleMode > 1 {
			magnitude, err := behaviorRandomInt(opts.Rand, 8, shapeSliderMaxTrackAngleDeg)
			if err != nil {
				return err
			}
			sign, err := behaviorRandomInt(opts.Rand, 0, 1)
			if err != nil {
				return err
			}
			angle = magnitude
			if sign == 0 {
				angle = -magnitude
			}
		}
		tan := math.Tan(float64(angle) * math.Pi / 180)
		sy := int(math.Round(float64(ty) - float64(tx)*tan))
		// Entire path from x=0..targetX (and a little beyond for overshoot) must stay in-bounds.
		endY := int(math.Round(float64(sy) + float64(travel)*tan))
		minY := minBehavior(sy, minBehavior(ty, endY))
		maxY := maxBehavior(sy, maxBehavior(ty, endY))
		if minY < margin || maxY > bitmapHeight-bitmapPieceSize-margin {
			continue
		}
		targetX, targetY, startY, trackAngle = tx, ty, sy, angle
		placed = true
		break
	}
	if !placed {
		// Safe horizontal fallback when random tilt cannot fit.
		tx, err := behaviorRandomInt(opts.Rand, firstX, lastX)
		if err != nil {
			return err
		}
		ty, err := behaviorRandomInt(opts.Rand, 18, bitmapHeight-bitmapPieceSize-18)
		if err != nil {
			return err
		}
		targetX, targetY, startY, trackAngle = tx, ty, ty, 0
	}

	piece, err := imageengine.ExtractPiece(background, image.Pt(targetX, targetY), mask)
	if err != nil {
		return err
	}
	// Keep both cutouts on the same drag path, at least one piece apart.
	// The two masks share a style, but always have different silhouettes.
	const span = lastX - firstX + 1
	offset, err := behaviorRandomInt(opts.Rand, bitmapPieceSize, span-bitmapPieceSize)
	if err != nil {
		return err
	}
	neighbor, err := behaviorRandomInt(opts.Rand, 0, 1)
	if err != nil {
		return err
	}
	otherMask, err := makeMask((shapeIndex + len(sliderShapePool) + 2*neighbor - 1) % len(sliderShapePool))
	if err != nil {
		return err
	}
	otherX := firstX + (targetX-firstX+offset)%span
	otherY := startY + int(math.Round(float64(otherX)*math.Tan(float64(trackAngle)*math.Pi/180)))
	fill, stroke := color.RGBA{R: 19, G: 29, B: 51, A: 218}, color.RGBA{R: 255, G: 255, B: 255, A: 245}
	if err := imageengine.DrawSlot(background, image.Pt(targetX, targetY), mask, fill, stroke, 3); err != nil {
		return err
	}
	if err := imageengine.DrawSlot(background, image.Pt(otherX, otherY), otherMask, fill, stroke, 3); err != nil {
		return err
	}
	pieceCanvas, err := engine.NewCanvas(bitmapPieceSize, bitmapPieceSize, color.Transparent)
	if err != nil {
		return err
	}
	if err := imageengine.DrawSlot(pieceCanvas.Image(), image.Point{}, mask, color.Transparent, stroke, 3); err != nil {
		return err
	}
	if err := pieceCanvas.DrawLayer(piece, image.Point{}, 255); err != nil {
		return err
	}
	// Soft edge polish: light noise on the plate only (piece stays clean for matching).
	if err := imageengine.AddNoise(background, engine.Random, imageengine.NoiseOptions{Dots: 90, Lines: 2, MaxAlpha: 22}); err != nil {
		return err
	}
	imageURI, err := imageengine.PNGDataURI(background, engine.Limits)
	if err != nil {
		return err
	}
	pieceURI, err := imageengine.PNGDataURI(pieceCanvas.Image(), engine.Limits)
	if err != nil {
		return err
	}
	tok.Mode = "slider"
	tok.TrackAngle = trackAngle
	tok.Point = BehaviorPoint{X: targetX * behaviorCoordinateMax / travel, Y: (targetY + bitmapPieceSize/2) * behaviorCoordinateMax / bitmapHeight}
	p.Kind = string(BehaviorShapeSlider)
	p.Image, p.Piece = imageURI, pieceURI
	p.Prompt = "Drag the shape into the matching cutout"
	// piece_y is the START top (value=0); clients apply track_angle while sliding right.
	p.Width, p.Height, p.PieceSize, p.PieceY = bitmapWidth, bitmapHeight, bitmapPieceSize, startY
	p.TrackAngle = trackAngle
	p.Shape = string(sliderShapePool[shapeIndex])
	p.Track = trackPresentation(tok)
	return nil
}

func randomBitmapInitialAngle(opts BehaviorOptions, target int) (int, error) {
	var candidates [301]int
	count := 0
	tolerance := maxBehavior(2, opts.Tolerance/100)
	for angle := 30; angle <= 330; angle++ {
		if angularDistance(angle, target) > tolerance {
			candidates[count] = angle
			count++
		}
	}
	if count == 0 {
		return 0, fmt.Errorf("rotation tolerance leaves no unsolved initial angle")
	}
	index, err := behaviorRandomInt(opts.Rand, 0, count-1)
	if err != nil {
		return 0, err
	}
	return candidates[index], nil
}

func populateBitmapRotate(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	background, err := renderBitmapBackground(engine, bitmapWidth, bitmapHeight)
	if err != nil {
		return err
	}
	hiddenRotation, err := behaviorRandomInt(opts.Rand, 30, 330)
	if err != nil {
		return err
	}
	target := normalizeBehaviorAngle(float64(-hiddenRotation))
	initial, err := randomBitmapInitialAngle(opts, target)
	if err != nil {
		return err
	}
	uri, err := rotatedBitmapURI(background, 112, hiddenRotation, engine.Limits)
	if err != nil {
		return err
	}
	tok.Mode, tok.Angle = "angle", target
	p.Kind, p.Image = string(BehaviorRotate), uri
	p.Prompt = "Rotate the center image until its edges align"
	p.Width, p.Height, p.PieceSize, p.InitialAngle = bitmapWidth, bitmapHeight, 112, initial
	p.Track = trackPresentation(tok)
	return nil
}

func populateBitmapAngle(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	background, err := renderBitmapBackground(engine, 220, 220)
	if err != nil {
		return err
	}
	hiddenRotation, err := behaviorRandomInt(opts.Rand, 30, 330)
	if err != nil {
		return err
	}
	target := normalizeBehaviorAngle(float64(-hiddenRotation))
	initial, err := randomBitmapInitialAngle(opts, target)
	if err != nil {
		return err
	}
	uri, err := rotatedBitmapURI(background, 220, hiddenRotation, engine.Limits)
	if err != nil {
		return err
	}
	tok.Mode, tok.Angle = "angle", target
	p.Kind, p.Image = string(BehaviorAngle), uri
	p.Prompt = "Rotate the image to its upright position"
	p.Width, p.Height, p.PieceSize, p.InitialAngle = 220, 220, 220, initial
	p.Track = trackPresentation(tok)
	return nil
}

func populateBitmapRestore(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	background, err := renderBitmapBackground(engine, bitmapWidth, bitmapHeight)
	if err != nil {
		return err
	}
	maxOffset, err := behaviorRandomInt(opts.Rand, 22, 34)
	if err != nil {
		return err
	}
	initialMagnitude, err := behaviorRandomInt(opts.Rand, maxOffset/2, maxOffset)
	if err != nil {
		return err
	}
	direction, err := behaviorRandomInt(opts.Rand, 0, 1)
	if err != nil {
		return err
	}
	initialOffset := initialMagnitude
	if direction == 0 {
		initialOffset = -initialOffset
	}
	movingPart := "top"
	part, err := behaviorRandomInt(opts.Rand, 0, 1)
	if err != nil {
		return err
	}
	if part == 1 {
		movingPart = "bottom"
	}
	hiddenOffset, err := behaviorRandomInt(opts.Rand, 4, maxOffset/2)
	if err != nil {
		return err
	}
	if initialOffset > 0 {
		hiddenOffset = -hiddenOffset
	}
	displaceBitmapStrip(background, hiddenOffset)
	uri, err := imageengine.PNGDataURI(background, engine.Limits)
	if err != nil {
		return err
	}
	tok.Mode = "restore_offset"
	tok.Point = BehaviorPoint{X: -hiddenOffset * 100, Y: behaviorCoordinateMax / 2}
	p.Kind, p.Image = string(BehaviorRestoreSlider), uri
	p.Prompt = "Slide the displaced half until the picture is restored"
	p.Width, p.Height = bitmapWidth, bitmapHeight
	p.MovingPart, p.MaxOffset, p.InitialOffset = movingPart, maxOffset, initialOffset
	p.Track = trackPresentation(tok)
	return nil
}

func bitmapEngine(opts BehaviorOptions) *imageengine.Engine {
	return imageengine.New(imageengine.Limits{MaxWidth: 512, MaxHeight: 512, MaxPixels: 512 * 512, MaxLayers: 32, MaxEncodedBytes: 512 << 10}, imageengine.CryptoRandom{Reader: opts.Rand})
}

func renderBitmapBackground(engine *imageengine.Engine, width, height int) (*image.RGBA, error) {
	if engine == nil {
		return nil, fmt.Errorf("captcha: nil bitmap engine")
	}
	return sceneCanvas(engine, width, height, 0)
}

func randomBitmapColor(engine *imageengine.Engine, min, max int) (color.RGBA, error) {
	values := [3]uint8{}
	for i := range values {
		value, err := imageengine.RandomInt(engine.Random, min, max+1)
		if err != nil {
			return color.RGBA{}, err
		}
		values[i] = uint8(value)
	}
	return color.RGBA{R: values[0], G: values[1], B: values[2], A: 255}, nil
}

// Only the rotation puzzles get a direction cue. Composite both tones over
// the opaque scene instead of storing straight-alpha colors in an RGBA image.
func drawOrientationMark(dst *image.RGBA) {
	b := dst.Bounds()
	cx, cy := b.Min.X+b.Dx()/2, b.Min.Y+b.Dy()/2
	height := min(24, b.Dy()/9)
	top := cy - 2*height
	for y := 0; y < height+height/2; y++ {
		half := y / 2
		if y >= height {
			half = height / 5
		}
		for dx := -half; dx <= half; dx++ {
			c := color.RGBA{R: 16, G: 43, B: 64, A: 230}
			if abs(dx) >= half-1 || (y >= height-2 && abs(dx) > height/5-2) || y >= height+height/2-2 {
				c = color.RGBA{R: 255, G: 255, B: 255, A: 240}
			}
			over(dst, cx+dx, top+y, c)
		}
	}
}

func drawRotationLandmarks(dst *image.RGBA, diameter int) {
	if dst == nil || diameter < 32 {
		return
	}
	b := dst.Bounds()
	cx, cy := b.Min.X+b.Dx()/2, b.Min.Y+b.Dy()/2
	span := diameter/2 + 18
	for offset := -3; offset <= 3; offset++ {
		c := color.RGBA{R: 255, G: 255, B: 255, A: 225}
		if abs(offset) >= 2 {
			c = color.RGBA{R: 18, G: 48, B: 70, A: 182}
		}
		drawLine(dst, cx-span, cy-span/4+offset, cx+span, cy+span/4+offset, c)
	}
	drawOrientationMark(dst)
}

func rotatedBitmapURI(dst *image.RGBA, size, angle int, limits imageengine.Limits) (string, error) {
	drawRotationLandmarks(dst, size)
	if err := rotateBitmapRegion(dst, size, angle, limits); err != nil {
		return "", err
	}
	// Interpolation adds many near-identical colors. Quantize after rotating
	// and reserve room for the data URI prefix and base64 padding.
	const maxPNG = ((64 << 10) - len("data:image/png;base64,")) / 4 * 3
	if limits.MaxEncodedBytes <= 0 || limits.MaxEncodedBytes > maxPNG {
		limits.MaxEncodedBytes = maxPNG
	}
	return imageengine.PNGDataURI(quantizeSelectionImage(dst), limits)
}

func rotateBitmapRegion(dst *image.RGBA, size, angle int, limits imageengine.Limits) error {
	b := dst.Bounds()
	if size <= 0 || size > min(b.Dx(), b.Dy()) {
		return imageengine.ErrInvalidDimensions
	}
	origin := b.Min.Add(image.Pt((b.Dx()-size)/2, (b.Dy()-size)/2))
	rect := image.Rectangle{Min: origin, Max: origin.Add(image.Pt(size, size))}
	rotated, err := imageengine.RotateScale(dst.SubImage(rect), float64(angle), 1, limits)
	if err != nil {
		return err
	}
	// Keep the stationary plate outside the moving disc. For the full-image
	// dial the exterior is a quiet matte, not unrotated fragments of the scene.
	if rect == b {
		draw.Draw(dst, b, image.NewUniform(sceneColor(0xf0f0fc)), image.Point{}, draw.Src)
	}
	mask := image.NewAlpha(image.Rect(0, 0, size, size))
	radius := float64(size) / 2
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			d := math.Hypot(float64(x)+.5-radius, float64(y)+.5-radius)
			mask.Pix[y*mask.Stride+x] = uint8(255 * min(1, max(0, radius+.5-d)))
		}
	}
	offset := image.Pt((rotated.Bounds().Dx()-size)/2, (rotated.Bounds().Dy()-size)/2)
	draw.DrawMask(dst, rect, rotated, offset, mask, image.Point{}, draw.Over)
	return nil
}

func displaceBitmapStrip(dst *image.RGBA, percent int) {
	// Match the restore strip's 5%..95% by 35.45%..64.55% crop.
	b := dst.Bounds()
	rect := image.Rect(b.Dx()*5/100, b.Dy()*3545/10000, b.Dx()*95/100, b.Dy()*6455/10000)
	copyImage := image.NewRGBA(b)
	draw.Draw(copyImage, b, dst, b.Min, draw.Src)
	shift := rect.Dx() * percent / 100
	for y := rect.Min.Y; y < rect.Max.Y; y++ {
		for x := rect.Min.X; x < rect.Max.X; x++ {
			source := x - shift
			for source < rect.Min.X {
				source += rect.Dx()
			}
			for source >= rect.Max.X {
				source -= rect.Dx()
			}
			dst.Set(x, y, copyImage.At(source, y))
		}
	}
}
