package imageengine

import (
	"image"
	"image/color"
	"math"
)

func RotateScale(src image.Image, degrees, scale float64, limits Limits) (*image.RGBA, error) {
	if src == nil || scale <= 0 || math.IsNaN(scale) || math.IsInf(scale, 0) {
		return nil, ErrInvalidImage
	}
	b := src.Bounds()
	if b.Empty() {
		return nil, ErrInvalidImage
	}
	radians := degrees * math.Pi / 180
	cosA, sinA := math.Abs(math.Cos(radians)), math.Abs(math.Sin(radians))
	width := int(math.Ceil((float64(b.Dx())*cosA + float64(b.Dy())*sinA) * scale))
	height := int(math.Ceil((float64(b.Dx())*sinA + float64(b.Dy())*cosA) * scale))
	limits = limits.normalized()
	if err := limits.validateDimensions(width, height); err != nil {
		return nil, err
	}
	dst := image.NewRGBA(image.Rect(0, 0, width, height))
	cx, cy := float64(b.Min.X+b.Max.X)/2, float64(b.Min.Y+b.Max.Y)/2
	dx, dy := float64(width)/2, float64(height)/2
	cosR, sinR := math.Cos(radians), math.Sin(radians)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			rx, ry := (float64(x)+0.5-dx)/scale, (float64(y)+0.5-dy)/scale
			sx := cosR*rx + sinR*ry + cx - 0.5
			sy := -sinR*rx + cosR*ry + cy - 0.5
			dst.SetRGBA(x, y, bilinearRGBA(src, sx, sy))
		}
	}
	return dst, nil
}

func bilinearRGBA(src image.Image, x, y float64) color.RGBA {
	b := src.Bounds()
	if x < float64(b.Min.X) || y < float64(b.Min.Y) || x > float64(b.Max.X-1) || y > float64(b.Max.Y-1) {
		return color.RGBA{}
	}
	x0, y0 := int(math.Floor(x)), int(math.Floor(y))
	x1, y1 := x0+1, y0+1
	if x1 >= b.Max.X {
		x1 = b.Max.X - 1
	}
	if y1 >= b.Max.Y {
		y1 = b.Max.Y - 1
	}
	tx, ty := x-float64(x0), y-float64(y0)
	// Interpolate premultiplied channels directly. The board and glyphs
	// are RGBA images: converting four colors through interfaces per pixel
	// otherwise allocates tens of thousands of objects per challenge.
	c00, c10 := sampleRGBA(src, x0, y0), sampleRGBA(src, x1, y0)
	c01, c11 := sampleRGBA(src, x0, y1), sampleRGBA(src, x1, y1)
	w00, w10 := (1-tx)*(1-ty), tx*(1-ty)
	w01, w11 := (1-tx)*ty, tx*ty
	mix := func(a, b, c, d uint8) uint8 {
		return uint8(w00*float64(a) + w10*float64(b) + w01*float64(c) + w11*float64(d) + .5)
	}
	return color.RGBA{
		R: mix(c00.R, c10.R, c01.R, c11.R),
		G: mix(c00.G, c10.G, c01.G, c11.G),
		B: mix(c00.B, c10.B, c01.B, c11.B),
		A: mix(c00.A, c10.A, c01.A, c11.A),
	}
}

func sampleRGBA(src image.Image, x, y int) color.RGBA {
	if rgba, ok := src.(*image.RGBA); ok {
		return rgba.RGBAAt(x, y)
	}
	return color.RGBAModel.Convert(src.At(x, y)).(color.RGBA)
}
