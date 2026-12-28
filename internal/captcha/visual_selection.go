package captcha

import (
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"maps"
	"math"
	"slices"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

const (
	selectionWidth   = 400
	selectionHeight  = 220
	selectionCount   = 8
	orderedTextCount = 3
)

type visualChoice struct {
	label string
	rect  image.Rectangle
	color color.RGBA
	size  int
	angle int
	shape visualShape
}

type visualShape string

const (
	shapeCircle   visualShape = "circle"
	shapeSquare   visualShape = "square"
	shapeTriangle visualShape = "triangle"
	shapeDiamond  visualShape = "diamond"
	shapeCube     visualShape = "cube"
	shapeCone     visualShape = "cone"
	shapeStar     visualShape = "star"
	shapeHeart    visualShape = "heart"
	shapePackage  visualShape = "package"
	shapeSmile    visualShape = "smile"
)

// Use letters only here. The separate image challenge already covers digits.
var textGlyphs = slices.Sorted(maps.Keys(letterStrokes))

// Darker than the icons so thin strokes retain contrast over pale scenes.
var letterInks = [...]uint32{0x194f9f, 0xa1213e, 0x096249, 0x8b480e, 0x622c95}

var selectionPalette = []struct {
	name string
	fill color.RGBA
}{
	{"蓝色", color.RGBA{R: 38, G: 108, B: 214, A: 255}},
	{"红色", color.RGBA{R: 208, G: 58, B: 66, A: 255}},
	{"绿色", color.RGBA{R: 32, G: 145, B: 92, A: 255}},
	{"黄色", color.RGBA{R: 224, G: 164, B: 32, A: 255}},
	{"紫色", color.RGBA{R: 126, G: 72, B: 191, A: 255}},
}

var iconShapes = []struct {
	name  string
	shape visualShape
}{
	{"圆形", shapeCircle}, {"正方形", shapeSquare}, {"三角形", shapeTriangle},
	{"菱形", shapeDiamond}, {"正方体", shapeCube}, {"圆锥体", shapeCone},
	{"星形", shapeStar}, {"爱心", shapeHeart}, {"包裹", shapePackage}, {"笑脸", shapeSmile},
}

func populateVisualTextClick(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	canvas, err := visualSelectionCanvas(engine)
	if err != nil {
		return err
	}
	perm, err := randomPermutation(opts.Rand, len(textGlyphs))
	if err != nil {
		return err
	}
	sizes := make([]image.Point, selectionCount)
	for i := range sizes {
		size, err := behaviorRandomInt(opts.Rand, 39, 54)
		if err != nil {
			return err
		}
		sizes[i] = image.Pt(size+18, size+18)
	}
	rects, err := selectionGridRects(opts, sizes)
	if err != nil {
		return err
	}
	choices := make([]visualChoice, selectionCount)
	for i := range choices {
		paletteIndex, err := behaviorRandomInt(opts.Rand, 0, len(letterInks)-1)
		if err != nil {
			return err
		}
		angle, err := behaviorRandomInt(opts.Rand, -22, 22)
		if err != nil {
			return err
		}
		choices[i] = visualChoice{label: textGlyphs[perm[i]], rect: rects[i]}
		// Draw at twice the display size and resample once, during rotation.
		glyph := renderGlyph(choices[i].label, 2*(sizes[i].X-18), letterInks[paletteIndex], i%3)
		rotated, err := imageengine.RotateScale(glyph, float64(angle), .5, engine.Limits)
		if err != nil {
			return err
		}
		at := image.Pt(rects[i].Min.X+(rects[i].Dx()-rotated.Bounds().Dx())/2, rects[i].Min.Y+(rects[i].Dy()-rotated.Bounds().Dy())/2)
		draw.Draw(canvas, rotated.Bounds().Sub(rotated.Bounds().Min).Add(at), rotated, rotated.Bounds().Min, draw.Over)
	}
	if err := addSelectionForeground(engine, canvas, opts.Intensity, true); err != nil {
		return err
	}
	p.Kind = string(BehaviorTextClick)
	if opts.OrderedText {
		if err := populateOrderedText(opts, engine, choices, tok, p); err != nil {
			return err
		}
	} else {
		target, err := behaviorRandomInt(opts.Rand, 0, len(choices)-1)
		if err != nil {
			return err
		}
		tok.Mode = "point"
		tok.Point = rectCenterCoordinate(choices[target].rect, selectionWidth, selectionHeight)
		p.Prompt = fmt.Sprintf("请点击字符 %s", choices[target].label)
	}
	p.Width, p.Height = selectionWidth, selectionHeight
	p.Image, err = imageengine.PNGDataURI(quantizeSelectionImage(canvas), engine.Limits)
	return err
}

// Show an ordered reference image. Only the server's sealed state contains
// the corresponding hit areas. Use the full padded glyph rectangle so touch
// users do not have to hit the exact centre of a rotated letter.
func populateOrderedText(opts BehaviorOptions, engine *imageengine.Engine, choices []visualChoice, tok *behaviorToken, p *BehaviorPresentation) error {
	order, err := randomPermutation(opts.Rand, len(choices))
	if err != nil {
		return err
	}
	const side = 144
	cue := image.NewRGBA(image.Rect(0, 0, orderedTextCount*side, side))
	tok.Mode = "ordered_text"
	tok.Targets = make([][]int, orderedTextCount)
	for i, index := range order[:orderedTextCount] {
		choice := choices[index]
		rect := choice.rect
		tok.Targets[i] = []int{rect.Min.X, rect.Min.Y, rect.Max.X, rect.Max.Y}
		glyph := renderGlyph(choice.label, 112, 0x152e45, 0)
		start := image.Pt(i*side+(side-glyph.Bounds().Dx())/2, (side-glyph.Bounds().Dy())/2)
		draw.Draw(cue, glyph.Bounds().Add(start), glyph, image.Point{}, draw.Over)
	}
	p.ClickCount = orderedTextCount
	p.Prompt = "按提示顺序点击图中的字母"
	p.Piece, err = imageengine.PNGDataURI(cue, engine.Limits)
	return err
}

func verifyOrderedText(tok behaviorToken, r BehaviorResponse) bool {
	if tok.Type != BehaviorTextClick || len(tok.Targets) != orderedTextCount || len(r.Points) != orderedTextCount ||
		r.Point != nil || len(r.Track) != 0 || r.Proof != "" || r.Angle != 0 || r.Offset != 0 {
		return false
	}
	for i, pt := range r.Points {
		if pt.X < 0 || pt.Y < 0 || pt.X >= behaviorCoordinateMax || pt.Y >= behaviorCoordinateMax {
			return false
		}
		box := tok.Targets[i]
		if len(box) != 4 || box[0] < 0 || box[1] < 0 || box[2] > selectionWidth || box[3] > selectionHeight {
			return false
		}
		x, y := pt.X*selectionWidth/behaviorCoordinateMax, pt.Y*selectionHeight/behaviorCoordinateMax
		if x < box[0] || x >= box[2] || y < box[1] || y >= box[3] {
			return false
		}
	}
	return true
}

func populateVisualIconClick(opts BehaviorOptions, tok *behaviorToken, p *BehaviorPresentation) error {
	engine := bitmapEngine(opts)
	canvas, err := visualSelectionCanvas(engine)
	if err != nil {
		return err
	}
	shapeIndex, err := behaviorRandomInt(opts.Rand, 0, len(iconShapes)-1)
	if err != nil {
		return err
	}
	colorIndex, err := behaviorRandomInt(opts.Rand, 0, len(selectionPalette)-1)
	if err != nil {
		return err
	}
	wantLargest, err := behaviorRandomInt(opts.Rand, 0, 1)
	if err != nil {
		return err
	}
	targetSize := 58
	qualifier := "最大的"
	if wantLargest == 0 {
		targetSize, qualifier = 30, "最小的"
	}
	sizes := make([]image.Point, selectionCount)
	for i := range sizes {
		sizes[i] = image.Pt(68, 68)
	}
	rects, err := selectionGridRects(opts, sizes)
	if err != nil {
		return err
	}
	placement, err := randomPermutation(opts.Rand, selectionCount)
	if err != nil {
		return err
	}
	choices := make([]visualChoice, selectionCount)
	for role, position := range placement {
		shape := iconShapes[(shapeIndex+role)%len(iconShapes)].shape
		palette := selectionPalette[(colorIndex+role)%len(selectionPalette)]
		size := 38 + (role%3)*6
		if role == 0 {
			shape, palette, size = iconShapes[shapeIndex].shape, selectionPalette[colorIndex], targetSize
		}
		// Add two same-color/same-shape decoys whose sizes cannot tie the unique answer.
		if role == 3 || role == 6 {
			shape, palette = iconShapes[shapeIndex].shape, selectionPalette[colorIndex]
			if wantLargest == 1 {
				size = 34 + role/3
			} else {
				size = 50 + role/3
			}
		}
		angle, err := behaviorRandomInt(opts.Rand, -24, 24)
		if err != nil {
			return err
		}
		choices[position] = visualChoice{rect: rects[position], color: palette.fill, size: size, angle: angle, shape: shape}
	}
	for _, choice := range choices {
		drawVisualShape(canvas, choice.rect.Min.X+choice.rect.Dx()/2, choice.rect.Min.Y+choice.rect.Dy()/2, choice.size, choice.angle, choice.shape, choice.color)
	}
	if err := addSelectionForeground(engine, canvas, maxBehavior(1, opts.Intensity/2), false); err != nil {
		return err
	}
	target := placement[0]
	tok.Mode = "point"
	tok.Point = rectCenterCoordinate(choices[target].rect, selectionWidth, selectionHeight)
	p.Kind = string(BehaviorIconClick)
	p.Prompt = fmt.Sprintf("请点击%s%s%s", qualifier, selectionPalette[colorIndex].name, iconShapes[shapeIndex].name)
	p.Width, p.Height = selectionWidth, selectionHeight
	p.Image, err = imageengine.PNGDataURI(quantizeSelectionImage(canvas), engine.Limits)
	return err
}

func visualSelectionCanvas(engine *imageengine.Engine) (*image.RGBA, error) {
	return sceneCanvas(engine, selectionWidth, selectionHeight, 185)
}

func quantizeSelectionImage(src *image.RGBA) *image.RGBA {
	if src == nil {
		return nil
	}
	dst := image.NewRGBA(src.Bounds())
	for y := src.Bounds().Min.Y; y < src.Bounds().Max.Y; y++ {
		for x := src.Bounds().Min.X; x < src.Bounds().Max.X; x++ {
			pixel := src.RGBAAt(x, y)
			pixel.R = quantizeSelectionChannel(pixel.R)
			pixel.G = quantizeSelectionChannel(pixel.G)
			pixel.B = quantizeSelectionChannel(pixel.B)
			pixel.A = 255
			dst.SetRGBA(x, y, pixel)
		}
	}
	return dst
}

func quantizeSelectionChannel(value uint8) uint8 {
	const step = 12
	quantized := (int(value) + step/2) / step * step
	if quantized > 255 {
		quantized = 255
	}
	return uint8(quantized)
}

func addSelectionForeground(engine *imageengine.Engine, dst *image.RGBA, intensity int, textMode bool) error {
	intensity = maxBehavior(1, minBehavior(intensity, 6))
	curves, alpha := 2, uint8(72)
	if !textMode {
		curves, alpha = 1, 62
	}
	for i := 0; i < curves; i++ {
		baseY := selectionHeight / 2
		if textMode {
			baseY = selectionHeight/4 + i*selectionHeight/2
		}
		jitter, err := imageengine.RandomInt(engine.Random, -12, 13)
		if err != nil {
			return err
		}
		baseY += jitter
		amplitude, err := imageengine.RandomInt(engine.Random, 12, 31)
		if err != nil {
			return err
		}
		period, err := imageengine.RandomInt(engine.Random, 58, 108)
		if err != nil {
			return err
		}
		phase, err := imageengine.RandomInt(engine.Random, 0, period)
		if err != nil {
			return err
		}
		shade, err := randomBitmapColor(engine, 30, 205)
		if err != nil {
			return err
		}
		shade.A = alpha
		previousY := baseY
		for x := 0; x < selectionWidth; x += 3 {
			y := baseY + int(float64(amplitude)*math.Sin(float64(x+phase)*2*math.Pi/float64(period)))
			drawThickSelectionLine(dst, maxBehavior(0, x-3), previousY, x, y, 1, shade)
			previousY = y
		}
	}
	marks := 14 + intensity*3
	if !textMode {
		marks = 7 + intensity
	}
	for i := 0; i < marks; i++ {
		x, err := imageengine.RandomInt(engine.Random, 4, selectionWidth-18)
		if err != nil {
			return err
		}
		y, err := imageengine.RandomInt(engine.Random, 4, selectionHeight-8)
		if err != nil {
			return err
		}
		length, err := imageengine.RandomInt(engine.Random, 7, 24)
		if err != nil {
			return err
		}
		shade, err := randomBitmapColor(engine, 35, 210)
		if err != nil {
			return err
		}
		shade.A = alpha - 24
		drawThickSelectionLine(dst, x, y, x+length, y+(i%3-1)*4, 1, shade)
	}
	return imageengine.AddNoise(dst, engine.Random, imageengine.NoiseOptions{Dots: 10 + intensity*4, Lines: 1 + intensity/2, MaxAlpha: uint8(minBehavior(int(alpha), 88))})
}

func addSelectionNoise(engine *imageengine.Engine, dst *image.RGBA, intensity int) error {
	intensity = maxBehavior(1, minBehavior(intensity, 6))
	return imageengine.AddNoise(dst, engine.Random, imageengine.NoiseOptions{Dots: 36 + intensity*18, Lines: 2 + intensity/2, MaxAlpha: 52})
}

func drawThickSelectionLine(dst *image.RGBA, x0, y0, x1, y1, radius int, shade color.RGBA) {
	for offset := -radius; offset <= radius; offset++ {
		drawLine(dst, x0, y0+offset, x1, y1+offset, shade)
	}
}

func selectionGridRects(opts BehaviorOptions, sizes []image.Point) ([]image.Rectangle, error) {
	if len(sizes) != selectionCount {
		return nil, fmt.Errorf("captcha: invalid selection item count")
	}
	rects := make([]image.Rectangle, len(sizes))
	for i, size := range sizes {
		col, row := i%4, i/4
		cell := image.Rect(col*selectionWidth/4, row*selectionHeight/2, (col+1)*selectionWidth/4, (row+1)*selectionHeight/2)
		maxJitterX := maxBehavior(1, (cell.Dx()-size.X)/2-7)
		maxJitterY := maxBehavior(1, (cell.Dy()-size.Y)/2-7)
		jx, err := behaviorRandomInt(opts.Rand, -maxJitterX, maxJitterX)
		if err != nil {
			return nil, err
		}
		jy, err := behaviorRandomInt(opts.Rand, -maxJitterY, maxJitterY)
		if err != nil {
			return nil, err
		}
		cx, cy := cell.Min.X+cell.Dx()/2+jx, cell.Min.Y+cell.Dy()/2+jy
		rects[i] = image.Rect(cx-size.X/2, cy-size.Y/2, cx+(size.X+1)/2, cy+(size.Y+1)/2)
	}
	return rects, nil
}

func rectCenterCoordinate(rect image.Rectangle, width, height int) BehaviorPoint {
	return BehaviorPoint{X: (rect.Min.X + rect.Dx()/2) * behaviorCoordinateMax / width, Y: (rect.Min.Y + rect.Dy()/2) * behaviorCoordinateMax / height}
}

// The cue and board share the same hand-drawn capitals. Round joins keep
// diagonal strokes continuous on small screens, even after tilting a glyph.
// Coordinates are on an 8 by 12 grid; the outer margin accommodates slant.
var letterStrokes = map[string][][]image.Point{
	"A": {{{0, 12}, {4, 0}, {8, 12}}, {{2, 8}, {6, 8}}},
	"B": {{{0, 0}, {5, 0}, {7, 1}, {8, 3}, {7, 5}, {5, 6}, {0, 6}}, {{0, 0}, {0, 12}, {5, 12}, {7, 11}, {8, 9}, {7, 7}, {5, 6}}},
	"C": {{{8, 2}, {6, 0}, {3, 0}, {1, 1}, {0, 4}, {0, 8}, {1, 11}, {3, 12}, {6, 12}, {8, 10}}},
	"D": {{{0, 0}, {4, 0}, {7, 2}, {8, 5}, {8, 7}, {7, 10}, {4, 12}, {0, 12}, {0, 0}}},
	"E": {{{8, 0}, {0, 0}, {0, 12}, {8, 12}}, {{0, 6}, {6, 6}}},
	"F": {{{8, 0}, {0, 0}, {0, 12}}, {{0, 6}, {6, 6}}},
	"H": {{{0, 0}, {0, 12}}, {{8, 0}, {8, 12}}, {{0, 6}, {8, 6}}},
	"J": {{{2, 0}, {8, 0}}, {{6, 0}, {6, 9}, {5, 11}, {3, 12}, {1, 11}, {0, 9}}},
	"K": {{{0, 0}, {0, 12}}, {{8, 0}, {0, 8}}, {{3, 5}, {8, 12}}},
	"L": {{{0, 0}, {0, 12}, {8, 12}}},
	"M": {{{0, 12}, {0, 0}, {4, 7}, {8, 0}, {8, 12}}},
	"N": {{{0, 12}, {0, 0}, {8, 12}, {8, 0}}},
	"P": {{{0, 12}, {0, 0}, {5, 0}, {7, 1}, {8, 3}, {7, 6}, {5, 7}, {0, 7}}},
	"R": {{{0, 12}, {0, 0}, {5, 0}, {7, 1}, {8, 3}, {7, 6}, {5, 7}, {0, 7}}, {{4, 7}, {8, 12}}},
	"S": {{{8, 1}, {6, 0}, {2, 0}, {0, 2}, {0, 4}, {2, 5}, {6, 7}, {8, 8}, {8, 10}, {6, 12}, {2, 12}, {0, 11}}},
	"T": {{{0, 0}, {8, 0}}, {{4, 0}, {4, 12}}},
	"U": {{{0, 0}, {0, 8}, {1, 11}, {3, 12}, {5, 12}, {7, 11}, {8, 8}, {8, 0}}},
	"V": {{{0, 0}, {4, 12}, {8, 0}}},
	"W": {{{-1, 0}, {1, 12}, {4, 5}, {7, 12}, {9, 0}}},
	"X": {{{0, 0}, {8, 12}}, {{8, 0}, {0, 12}}},
	"Y": {{{0, 0}, {4, 6}, {8, 0}}, {{4, 6}, {4, 12}}},
	"Z": {{{0, 0}, {8, 0}, {0, 12}, {8, 12}}},
}

func renderGlyph(label string, size int, ink uint32, style int) *image.RGBA {
	dst := image.NewRGBA(image.Rect(0, 0, size, size))
	pen := scene{dst: dst, scale: float64(size) / 16}
	width, slant := 2.05, 0.0
	switch style {
	case 1:
		slant = .16
	case 2:
		width, slant = 2.35, -.08
	}
	project := func(p image.Point) (float64, float64) {
		return 4 + float64(p.X) + slant*float64(6-p.Y), 2 + float64(p.Y)
	}
	for _, stroke := range letterStrokes[label] {
		x, y := project(stroke[0])
		for _, p := range stroke[1:] {
			nx, ny := project(p)
			pen.line(ink, x, y, nx, ny, width)
			x, y = nx, ny
		}
	}
	return dst
}

// Use the same silhouettes in both selection and scratch challenges.
// Draw at double resolution so small details survive rotation on mobile.
func drawVisualShape(dst *image.RGBA, cx, cy, size, angle int, shape visualShape, fill color.RGBA) {
	const paper = 0xfff9e9
	ink := uint32(fill.R)<<16 | uint32(fill.G)<<8 | uint32(fill.B)
	shadow, light := sceneMix(ink, 0x071e36, .32), sceneMix(ink, paper, .33)
	side := int(math.Ceil(float64(size) * 2.4))
	local := image.NewRGBA(image.Rect(0, 0, side, side))
	pen := scene{dst: local, w: 24, h: 24, scale: float64(side) / 24}
	switch shape {
	case shapeCircle:
		pen.oval(ink, 12, 12, 10, 10)
	case shapeSquare:
		pen.rect(ink, 4, 4, 16, 16)
	case shapeDiamond:
		pen.poly(ink, 12, 1, 20, 12, 12, 23, 4, 12)
	case shapeTriangle:
		pen.poly(ink, 12, 2, 22, 20, 2, 20)
	case shapeCube:
		pen.poly(ink, 3, 7, 12, 2, 21, 7, 21, 17, 12, 22, 3, 17)
		pen.poly(light, 3, 7, 12, 2, 21, 7, 12, 12)
		pen.poly(shadow, 12, 12, 21, 7, 21, 17, 12, 22)
	case shapeCone:
		pen.poly(ink, 12, 1, 21, 18, 3, 18)
		pen.poly(shadow, 12, 1, 21, 18, 15, 18)
		pen.oval(shadow, 12, 18, 9, 3.5)
		pen.oval(light, 12, 18, 8, 2.5)
	case shapePackage:
		pen.rect(ink, 3, 9, 18, 12)
		pen.rect(shadow, 3, 9, 18, 3)
		pen.rect(light, 2, 6, 20, 4)
		pen.rect(paper, 10.5, 6, 3, 15)
		pen.oval(ink, 9, 4.5, 3.6, 2.8)
		pen.oval(ink, 15, 4.5, 3.6, 2.8)
		pen.oval(paper, 9, 4.5, 1.65, 1.15)
		pen.oval(paper, 15, 4.5, 1.65, 1.15)
	case shapeStar:
		pen.poly(ink, 12, 1, 15, 8, 23, 9, 17, 14, 19, 22, 12, 18, 5, 22, 7, 14, 1, 9, 9, 8)
	case shapeHeart:
		pen.oval(ink, 7.5, 9, 5.5, 5.5)
		pen.oval(ink, 16.5, 9, 5.5, 5.5)
		pen.poly(ink, 3, 12, 12, 8, 21, 12, 12, 22)
	case shapeSmile:
		pen.oval(ink, 12, 12, 10, 10)
		pen.oval(paper, 8.5, 9, 1.25, 1.85)
		pen.oval(paper, 15.5, 9, 1.25, 1.85)
		pen.line(paper, 7.5, 14, 9.5, 16, 1.65)
		pen.line(paper, 9.5, 16, 12, 16.8, 1.65)
		pen.line(paper, 12, 16.8, 14.5, 16, 1.65)
		pen.line(paper, 14.5, 16, 16.5, 14, 1.65)
	}
	rotated, err := imageengine.RotateScale(local, float64(angle), .5, imageengine.DefaultLimits())
	if err != nil {
		return
	}
	at := image.Pt(cx-rotated.Bounds().Dx()/2, cy-rotated.Bounds().Dy()/2)
	draw.Draw(dst, rotated.Bounds().Add(at), rotated, rotated.Bounds().Min, draw.Over)
}
