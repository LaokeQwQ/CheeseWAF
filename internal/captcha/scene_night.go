package captcha

import "math"

func (s *scene) stars(count int) {
	for i := range count {
		x, y := s.between(0, s.w), s.between(0, s.h*.65)
		r := s.between(.4, 1.2)
		if i%15 == 0 {
			s.line(0xffe3bc, x-3, y, x+3, y, .65)
			s.line(0xffe3bc, x, y-4, x, y+4, .65)
		}
		s.oval(0xfff3cc, x, y, r, r)
	}
}

func (s *scene) metro() {
	s.sky(0x392d75, 0xfa89a1)
	s.stars(42)
	moon := s.w * s.between(.19, .76)
	s.oval(0xffe5c2, moon, 34, 16, 16)
	s.oval(0x5a407f, moon-6, 30, 14, 14)
	water := s.h * .7
	for layer, c := range []uint32{0x795296, 0x463574, 0x23295a} {
		for x := -5.; x < s.w; x += s.between(11, 22) {
			w := s.between(12, 31)
			h := s.between(20, water*(.74-float64(layer)*.2))
			if layer == 1 && x > s.w*.6 && x < s.w*.7 {
				h = water * .83
			}
			y := water - h
			s.rect(c, x, y, w, h)
			if h > 52 {
				s.rect(c, x+4, y-6, w-8, 6)
				s.rect(c, x+w/2, y-17, 1, 13)
				s.oval(0xff879d, x+w/2, y-17, 1, 1)
			}
			if layer == 0 {
				continue
			}
			light := sceneMix(0xffc38a, 0x96e9ef, s.between(0, 1))
			for row := y + 4; row < water-3; row += 6 {
				for col := x + 3; col < x+w-2; col += 5 {
					if s.rng.Intn(3) == 0 {
						s.rect(light, col, row, 2.5, 2)
					}
				}
			}
		}
	}
	s.lake(water, 0x65549d, 0x111d55)
	for range 36 {
		x := s.between(0, s.w)
		c := sceneMix(0xff976f, 0x59e6ea, s.between(0, 1))
		for j := 0.; j < 9; j++ {
			y := water + j*s.between(2, 7)
			s.rect(sceneMix(c, 0x302361, j/9), x+s.between(-3, 3), y, s.between(1, 6), 1)
		}
	}
	deck := water - 7
	l, r := s.w*.23, s.w*.78
	for _, x := range []float64{l, r} {
		s.rect(0x15234a, x-3, deck-48, 6, 67)
		s.rect(0xef866c, x-3, deck-48, 1, 48)
		s.oval(0xffdeb2, x, deck-51, 2, 2)
	}
	for i := 0.; i <= 64; i++ {
		t := i / 64
		x := l + (r-l)*t
		y := deck - 47 + 149*t*(1-t)
		if i > 0 {
			a := t - 1./64
			s.line(0xffb485, x, y, l+(r-l)*a, deck-47+149*a*(1-a), 1.4)
		}
		if int(i)%4 == 0 {
			s.rect(0x1c2546, x, y, 1, deck-y)
		}
	}
	s.line(0xffb485, 0, deck-8, l, deck-47, 1.4)
	s.line(0xffb485, r, deck-47, s.w, deck-8, 1.4)
	s.rect(0x171d40, 0, deck, s.w, 5)
	for x := 0.; x < s.w; x += 9 {
		s.oval(0xfde08d, x, deck, .9, .9)
	}
}

func (s *scene) orbit() {
	s.sky(0x162451, 0xc464b2)
	s.stars(124)
	for range 3 {
		x, y := s.between(28, s.w), s.between(0, s.h*.48)
		s.line(0xb99acb, x, y, x-20, y+9, .8)
		s.oval(0xfff5ed, x-20, y+9, 1.6, 1.6)
	}
	x, y, r := s.w*s.between(.34, .61), s.h*.38, s.between(31, 43)
	s.oval(0xf79973, x, y, r, r)
	// Banded atmosphere and a tilted double ring with a far and near arc.
	for row := -r + 1; row < r-1; row += 1 {
		dx := math.Sqrt(r*r - row*row)
		c := sceneMix(0xffdc95, 0xc75689, (row+r)/(r*2)+math.Sin(row*.43)*.095)
		s.rect(c, x-dx, y+row, dx*2, 1.2)
	}
	for _, size := range []float64{1.95, 1.73} {
		width := 1.1
		if size < 1.8 {
			width = 5
		}
		for i := 0; i <= 120; i++ {
			a := 2 * math.Pi * float64(i) / 120
			dx := math.Cos(a) * r * size
			dy := math.Sin(a) * r * size * .21
			if dy < 0 && dx*dx+dy*dy < r*r {
				continue
			}
			s.oval(0xffedcb, x+dx*.96+dy*.28, y+dy*.96-dx*.28, width, width*.68)
		}
	}
	s.oval(0x83d8ed, s.w*.81, 38, 13, 13)
	s.oval(0x4776af, s.w*.81+2, 41, 10, 10)
	s.ridge(0xa3519d, s.h*.73, 17, 6)
	s.ridge(0x583b83, s.h*.84, 25, 4)
	s.ridge(0x252552, s.h*.93, 11, 3)
}
