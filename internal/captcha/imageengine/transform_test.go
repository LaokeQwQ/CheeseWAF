package imageengine

import (
	"image"
	"image/color"
	"testing"
)

func TestBilinearPremultipliedSubimage(t *testing.T) {
	rect := image.Rect(4, 5, 6, 7)
	a := image.NewRGBA(image.Rect(0, 0, 10, 10)).SubImage(rect).(*image.RGBA)
	b := image.NewNRGBA(rect)
	for i, c := range []color.NRGBA{
		{R: 255, A: 255}, {G: 255, A: 128}, {B: 255, A: 64}, {R: 255, G: 255, A: 0},
	} {
		x, y := rect.Min.X+i%2, rect.Min.Y+i/2
		a.Set(x, y, c)
		b.SetNRGBA(x, y, c)
	}
	for _, src := range []image.Image{a, b} {
		if got := bilinearRGBA(src, 4.5, 5.5); got != (color.RGBA{R: 64, G: 32, B: 16, A: 112}) {
			t.Fatalf("unexpected center sample for %T: %+v", src, got)
		}
		if got := bilinearRGBA(src, 3.9, 5); got != (color.RGBA{}) {
			t.Fatal("read outside subimage")
		}
	}
}

func TestRotateScaleTransparentEdgesKeepSourceHue(t *testing.T) {
	src := image.NewRGBA(image.Rect(0, 0, 24, 24))
	fill := color.RGBA{R: 225, G: 38, B: 62, A: 255}
	for y := 5; y < 19; y++ {
		for x := 5; x < 19; x++ {
			src.SetRGBA(x, y, fill)
		}
	}

	rotated, err := RotateScale(src, 23, 1, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for y := rotated.Bounds().Min.Y; y < rotated.Bounds().Max.Y; y++ {
		for x := rotated.Bounds().Min.X; x < rotated.Bounds().Max.X; x++ {
			pixel := rotated.RGBAAt(x, y)
			if pixel.A == 0 || pixel.A == 255 {
				continue
			}
			if int(pixel.R)*3 < int(pixel.A)*2 || pixel.G > pixel.R/2 || pixel.B > pixel.R/2 {
				t.Fatalf("transparent edge changed hue at (%d,%d): %#v", x, y, pixel)
			}
		}
	}
}
