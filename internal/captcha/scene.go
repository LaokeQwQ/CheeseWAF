package captcha

import (
	"image"
	"image/color"
	"image/draw"
	"math"
	mrand "math/rand"
	"slices"

	"github.com/LaokeQwQ/CheeseWAF/internal/captcha/imageengine"
)

// The artwork is drawn locally. Its random stream is for decoration only;
// no answer, piece location, or prompt is passed to these painters.
type scene struct {
	dst         *image.RGBA
	rng         *mrand.Rand
	w, h, scale float64
}

var scenePainters = [...]func(*scene){
	(*scene).alpine, (*scene).coast, (*scene).dunes, (*scene).metro,
	(*scene).balloons, (*scene).reef, (*scene).orbit, (*scene).orchard,
}

// A light wash goes behind glyphs, not over them. Puzzle pieces are cut from
// the finished scene so that the texture stays continuous when aligned.
func paintScene(dst *image.RGBA, rng *mrand.Rand, kind int, wash uint8) {
	width, height := dst.Bounds().Dx(), dst.Bounds().Dy()
	if width == 0 || height == 0 {
		return
	}
	scale := min(float64(width)/240, float64(height)/180)
	s := scene{dst: dst, rng: rng, w: float64(width) / scale, h: float64(height) / scale, scale: scale}
	scenePainters[kind](&s)
	s.finish(wash)
}

func sceneCanvas(engine *imageengine.Engine, width, height int, wash uint8) (*image.RGBA, error) {
	canvas, err := engine.NewCanvas(width, height, nil)
	if err != nil {
		return nil, err
	}
	seed, err := engine.Random.Uint64()
	if err != nil {
		return nil, err
	}
	rng := mrand.New(mrand.NewSource(int64(seed)))
	paintScene(canvas.Image(), rng, rng.Intn(len(scenePainters)), wash)
	return canvas.Image(), nil
}

func (s *scene) between(lo, hi float64) float64 { return lo + s.rng.Float64()*(hi-lo) }
func (s *scene) px(x float64) int               { return int(math.Round(x * s.scale)) }
func sceneColor(c uint32) color.RGBA {
	return color.RGBA{R: uint8(c >> 16), G: uint8(c >> 8), B: uint8(c), A: 255}
}
func sceneMix(a, b uint32, t float64) uint32 {
	c := blend(sceneColor(a), sceneColor(b), t, 0)
	return uint32(c.R)<<16 | uint32(c.G)<<8 | uint32(c.B)
}

func (s *scene) sky(top, bottom uint32) {
	bounds := s.dst.Bounds()
	for y := 0; y < bounds.Dy(); y++ {
		c := sceneMix(top, bottom, float64(y)/float64(bounds.Dy()))
		draw.Draw(s.dst, image.Rect(0, y, bounds.Dx(), y+1), image.NewUniform(sceneColor(c)), image.Point{}, draw.Src)
	}
}

func (s *scene) rect(c uint32, x, y, w, h float64) {
	left, top := s.px(x), s.px(y)
	draw.Draw(s.dst, image.Rect(left, top, max(left+1, s.px(x+w)), max(top+1, s.px(y+h))), image.NewUniform(sceneColor(c)), image.Point{}, draw.Src)
}

func (s *scene) oval(c uint32, x, y, rx, ry float64) {
	cx, cy := x*s.scale, y*s.scale
	rx, ry = max(.55, rx*s.scale), max(.55, ry*s.scale)
	ink := image.NewUniform(sceneColor(c))
	for row := max(0, int(cy-ry)); row <= min(s.dst.Bounds().Dy()-1, int(cy+ry)); row++ {
		v := (float64(row) + .5 - cy) / ry
		if math.Abs(v) > 1 {
			continue
		}
		d := rx * math.Sqrt(1-v*v)
		draw.Draw(s.dst, image.Rect(int(cx-d), row, int(cx+d+.5), row+1), ink, image.Point{}, draw.Src)
	}
}

// Scanline fill works for concave silhouettes as well as simple triangles.
func (s *scene) poly(c uint32, xy ...float64) {
	lo, hi := s.h, 0.0
	for i := 1; i < len(xy); i += 2 {
		lo, hi = min(lo, xy[i]), max(hi, xy[i])
	}
	ink := image.NewUniform(sceneColor(c))
	edges := make([]float64, 0, len(xy)/2)
	end := min(s.px(hi), s.dst.Bounds().Dy())
	for row := max(0, s.px(lo)); row < end; row++ {
		y := (float64(row) + .5) / s.scale
		edges = edges[:0]
		ax, ay := xy[len(xy)-2], xy[len(xy)-1]
		for j := 0; j < len(xy); j += 2 {
			bx, by := xy[j], xy[j+1]
			if (ay <= y) != (by <= y) {
				edges = append(edges, ax+(bx-ax)*(y-ay)/(by-ay))
			}
			ax, ay = bx, by
		}
		slices.Sort(edges)
		for j := 1; j < len(edges); j += 2 {
			draw.Draw(s.dst, image.Rect(s.px(edges[j-1]), row, s.px(edges[j]), row+1), ink, image.Point{}, draw.Src)
		}
	}
}

func (s *scene) line(c uint32, x1, y1, x2, y2, width float64) {
	if width*s.scale <= 1.25 {
		drawLine(s.dst, s.px(x1), s.px(y1), s.px(x2), s.px(y2), sceneColor(c))
		return
	}
	r := width / 2
	dx, dy := x2-x1, y2-y1
	if d := math.Hypot(dx, dy); d > 0 {
		nx, ny := -dy*r/d, dx*r/d
		s.poly(c, x1+nx, y1+ny, x1-nx, y1-ny, x2-nx, y2-ny, x2+nx, y2+ny)
	}
	s.oval(c, x1, y1, r, r)
	s.oval(c, x2, y2, r, r)
}

// Vary the light and direction even when a scene recurs. Share a small
// amount of grain across subpixels so 2x puzzle images stay compressible.
func (s *scene) finish(wash uint8) {
	img := s.dst
	width, height := img.Bounds().Dx(), img.Bounds().Dy()
	flip := s.rng.Intn(2) == 0
	tone := [3]int{s.rng.Intn(21) - 10, s.rng.Intn(15) - 7, s.rng.Intn(21) - 10}
	var lut [3][256]int
	for k, t := range tone {
		for v := range lut[k] {
			lut[k][v] = ((v+t)*(255-int(wash)) + 248*int(wash)) / 255
		}
	}
	grain := make([]int, (width+1)/2)
	for y := 0; y < height; y++ {
		if y%2 == 0 {
			for i := range grain {
				grain[i] = s.rng.Intn(7) - 3
			}
		}
		row := img.Pix[y*img.Stride:][:4*width]
		for x := 0; x < width; x++ {
			i, j := x*4, (width-1-x)*4
			if flip && i < j {
				for k := range 3 {
					row[i+k], row[j+k] = row[j+k], row[i+k]
				}
			}
			for k := range 3 {
				row[i+k] = uint8(max(0, min(255, lut[k][row[i+k]]+grain[x/2])))
			}
		}
	}
}
