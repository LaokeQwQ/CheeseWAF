package captcha

import (
	"bytes"
	"image"
	"image/color"
	"image/draw"
	"math"
	mrand "math/rand"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

func TestShapeSliderInclineUsesPixelRoundingNotDropTolerance(t *testing.T) {
	// A short, shallow incline used to be sensitive to the randomly chosen
	// piece location. Exercise it in both directions at a fixed position.
	const targetX = bitmapPieceSize + 20
	const travel = bitmapWidth - bitmapPieceSize
	const centerY = bitmapHeight / 2
	for _, angle := range []int{-12, -8, 0, 8, 12} {
		tok := behaviorToken{
			TrackAngle: angle, Tolerance: 300,
			Point: BehaviorPoint{X: targetX * behaviorCoordinateMax / travel, Y: centerY * behaviorCoordinateMax / bitmapHeight},
		}
		slope := math.Tan(float64(angle) * math.Pi / 180)
		start := math.Round(centerY - targetX*slope)
		var rendered []BehaviorTrackPoint
		for _, x := range []int{500, tok.Point.X / 2, tok.Point.X} {
			row := start + float64(x)*travel/behaviorCoordinateMax*slope
			rendered = append(rendered, BehaviorTrackPoint{X: x, Y: int(math.Round(row * behaviorCoordinateMax / bitmapHeight))})
		}
		if !verifySliderTrackAngle(tok, rendered) {
			t.Errorf("rounded display coordinates rejected at %d degrees", angle)
		}
		for i := range rendered {
			rendered[i].Y = tok.Point.Y
		}
		if verifySliderTrackAngle(tok, rendered) != (angle == 0) {
			t.Errorf("unexpected horizontal motion decision at %d degrees", angle)
		}
	}
}

func TestDrawRotationLandmarksCrossesCenterCrop(t *testing.T) {
	base := color.RGBA{R: 20, G: 40, B: 60, A: 255}
	canvas := image.NewRGBA(image.Rect(0, 0, 320, 180))
	for y := canvas.Bounds().Min.Y; y < canvas.Bounds().Max.Y; y++ {
		for x := canvas.Bounds().Min.X; x < canvas.Bounds().Max.X; x++ {
			canvas.SetRGBA(x, y, base)
		}
	}

	drawRotationLandmarks(canvas, 112)
	cx, cy := canvas.Bounds().Dx()/2, canvas.Bounds().Dy()/2
	insideChanged := false
	outsideChanged := false
	for y := canvas.Bounds().Min.Y; y < canvas.Bounds().Max.Y; y++ {
		for x := canvas.Bounds().Min.X; x < canvas.Bounds().Max.X; x++ {
			if canvas.RGBAAt(x, y).A != 255 {
				t.Fatal("rotation marks must be composited over the scene")
			}
			if canvas.RGBAAt(x, y) == base {
				continue
			}
			distanceSquared := (x-cx)*(x-cx) + (y-cy)*(y-cy)
			if distanceSquared <= 56*56 {
				insideChanged = true
			} else {
				outsideChanged = true
			}
		}
	}
	if !insideChanged || !outsideChanged {
		t.Fatalf("rotation landmark must cross crop boundary: inside=%v outside=%v", insideChanged, outsideChanged)
	}
}

func TestBitmapBackgroundOmitsRotationMarks(t *testing.T) {
	engine := func() *imageengine.Engine {
		return bitmapEngine(BehaviorOptions{Rand: bytes.NewReader(make([]byte, 8))})
	}
	want, err := sceneCanvas(engine(), bitmapWidth, bitmapHeight, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := renderBitmapBackground(engine(), bitmapWidth, bitmapHeight)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Pix, want.Pix) {
		t.Fatal("non-rotation background contains extra marks")
	}
}

func TestRotateBitmapRegionKeepsOpaqueCorners(t *testing.T) {
	left := color.RGBA{R: 71, G: 159, B: 207, A: 255}
	right := color.RGBA{R: 188, G: 180, B: 223, A: 255}
	for _, tc := range []struct{ w, h, diameter int }{{bitmapWidth, bitmapHeight, 112}, {220, 220, 220}} {
		dst := image.NewRGBA(image.Rect(0, 0, tc.w, tc.h))
		draw.Draw(dst, dst.Bounds(), image.NewUniform(left), image.Point{}, draw.Src)
		draw.Draw(dst, image.Rect(tc.w/2, 0, tc.w, tc.h), image.NewUniform(right), image.Point{}, draw.Src)
		if err := rotateBitmapRegion(dst, tc.diameter, 45, imageengine.DefaultLimits()); err != nil {
			t.Fatal(err)
		}
		if dst.RGBAAt(tc.w/2-4, tc.h/2+15) != right {
			t.Fatal("disc interior did not rotate")
		}
		for y := 0; y < tc.h; y++ {
			for x := 0; x < tc.w; x++ {
				c := dst.RGBAAt(x, y)
				if c.A != 255 || c.R < left.R || c.G < left.G || c.B < left.B {
					t.Fatalf("diameter %d: dark or transparent pixel at %d,%d: %v", tc.diameter, x, y, c)
				}
				// Outside the one-pixel antialiased edge, retain either the
				// stationary image or one continuous matte on a full dial.
				dx, dy := 2*x+1-tc.w, 2*y+1-tc.h
				if dx*dx+dy*dy <= (tc.diameter+1)*(tc.diameter+1) {
					continue
				}
				want := left
				if tc.diameter == tc.w {
					want = dst.RGBAAt(0, 0)
				} else if x >= tc.w/2 {
					want = right
				}
				if c != want {
					t.Fatalf("diameter %d: rotation leaked outside disc at %d,%d", tc.diameter, x, y)
				}
			}
		}
	}
}

func TestRotatedBitmapScenesStayWithinBudget(t *testing.T) {
	for _, tc := range []struct{ w, h, diameter int }{{bitmapWidth, bitmapHeight, 112}, {220, 220, 220}} {
		maxURI := 0
		for kind := range scenePainters {
			for i, angle := range []int{31, 135, 286} {
				dst := image.NewRGBA(image.Rect(0, 0, tc.w, tc.h))
				seed := int64(31*kind + i)
				rng := mrand.New(mrand.NewSource(seed))
				paintScene(dst, rng, kind, 0)
				uri, err := rotatedBitmapURI(dst, tc.diameter, angle, bitmapEngine(BehaviorOptions{}).Limits)
				if err != nil || len(uri) > 64<<10 {
					t.Fatalf("scene %d (%dx%d) seed %d: %d bytes, %v", kind, tc.w, tc.h, seed, len(uri), err)
				}
				maxURI = max(maxURI, len(uri))
				if got := decodePNGDataURI(t, uri).Bounds(); got != dst.Bounds() {
					t.Fatalf("scene %d bounds: %v", kind, got)
				}
			}
		}
		t.Logf("%dx%d max data URI: %d bytes", tc.w, tc.h, maxURI)
	}
}
