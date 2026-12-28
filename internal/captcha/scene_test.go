package captcha

import (
	"bytes"
	"image"
	mrand "math/rand"
	"testing"
	"time"
)

func TestSceneFamiliesAndVariations(t *testing.T) {
	if len(scenePainters) < 8 {
		t.Fatal("missing illustration families")
	}
	render := func(kind int, seed int64) []byte {
		img := image.NewRGBA(image.Rect(0, 0, 320, 150))
		paintScene(img, mrand.New(mrand.NewSource(seed)), kind, 0)
		if !img.Opaque() {
			t.Fatalf("transparent pixel in scene %d", kind)
		}
		return img.Pix
	}
	var previous [][]byte
	for kind := range scenePainters {
		base := render(kind, 10)
		if !bytes.Equal(base, render(kind, 10)) || bytes.Equal(base, render(kind, 20)) {
			t.Fatalf("scene %d did not respect its private random stream", kind)
		}
		for i, other := range previous {
			if bytes.Equal(base, other) {
				t.Fatalf("scenes %d and %d repeated", kind, i)
			}
		}
		previous = append(previous, base)
	}
}

func TestTextClickUsesDistinctLetters(t *testing.T) {
	if len(textGlyphs) < selectionCount {
		t.Fatal("not enough distinct letters for the board")
	}
	for style := range 3 {
		seen := make(map[string]bool)
		for _, label := range textGlyphs {
			const side = 78 // smallest board glyph, before downsampling
			img := renderGlyph(label, side, letterInks[0], style)
			key := string(img.Pix)
			if len(label) != 1 || label[0] < 'A' || label[0] > 'Z' || seen[key] {
				t.Fatalf("ambiguous letter %q in style %d", label, style)
			}
			seen[key] = true
			ink := 0
			for y := range side {
				for x := range side {
					if img.RGBAAt(x, y).A == 0 {
						continue
					}
					if x == 0 || x == side-1 || y == 0 || y == side-1 {
						t.Fatalf("letter %q clipped in style %d", label, style)
					}
					ink++
				}
			}
			if ink < side*side/12 {
				t.Fatalf("letter %q missing strokes in style %d", label, style)
			}
		}
	}
}

func TestServerMeasuredSliderTiming(t *testing.T) {
	for _, tc := range []struct {
		age, reported int
		valid         bool
	}{{449, 450, false}, {450, 450, true}, {500, 0, false}, {500, 750, true}, {500, 751, false}, {30000, 600, true}} {
		if got := ValidSliderTiming(time.Duration(tc.age)*time.Millisecond, 450*time.Millisecond, tc.reported); got != tc.valid {
			t.Errorf("server timing %+v = %v", tc, got)
		}
	}
}
