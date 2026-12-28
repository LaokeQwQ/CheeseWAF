package captcha

import "math"

func (s *scene) clouds(c uint32) {
	for range 7 {
		x, y, k := s.between(0, s.w), s.between(.1, .42)*s.h, s.between(.5, 1.4)
		s.oval(c, x, y, 32*k, 1.6*k)
		for range 6 {
			r := s.between(2, 7) * k
			s.oval(c, x+s.between(-16, 16)*k, y-r*.45, r*1.7, r*.65)
		}
	}
}

func (s *scene) ridge(c uint32, y, amplitude, roughness float64) {
	phase := s.between(0, 2*math.Pi)
	points := []float64{-1, s.h + 1}
	for x := -1.; x <= s.w+7; x += 7 {
		v := .72*math.Sin(x/48+phase) + .28*math.Cos(x/19-phase)
		points = append(points, x, y+amplitude*v+s.between(-roughness, roughness))
	}
	s.poly(c, append(points, s.w+1, s.h+1)...)
}

func (s *scene) lake(y float64, top, bottom uint32) {
	for i := s.px(y); i < s.dst.Bounds().Dy(); i++ {
		t := (float64(i)/s.scale - y) / (s.h - y)
		s.rect(sceneMix(top, bottom, t), 0, float64(i)/s.scale, s.w, 1/s.scale)
	}
	for range 85 {
		x, fy := s.between(0, s.w), s.between(y, s.h)
		c := sceneMix(top, bottom, (fy-y)/(s.h-y))
		s.rect(sceneMix(c, 0xfff6da, s.between(.15, .55)), x, fy, s.between(1, 17), s.between(.4, 1.2))
	}
}

func (s *scene) pine(x, y, h float64, c uint32) {
	s.rect(c, x-h*.021, y-h*.5, h*.042, h*.5)
	for i := 0.; i < 3; i++ {
		top, r := y-h+i*h*.2, (.13+.031*i)*h
		s.poly(c, x, top, x+r, top+h*.48, x, top+h*.42, x-r, top+h*.48)
	}
}

func (s *scene) alpine() {
	s.sky(0x258abe, 0xfff0c4)
	s.oval(0xffefb4, s.w*s.between(.18, .35), 35, 16, 16)
	s.clouds(0xfff9e7)
	shore := s.h * s.between(.62, .69)
	s.ridge(0x749ab6, shore-34, 21, 5)
	for x := s.between(12, 84); x < s.w+76; x += s.between(62, 101) {
		y := s.between(20, shore-52)
		h := (shore - y) * 1.1
		s.poly(0x54829e, x-h, y+h, x, y, x+h*1.15, y+h)
		s.poly(0x355878, x, y, x+h*1.15, y+h, x-h*.12, y+h, x+h*.17, y+h*.48)
		s.poly(0xfffcf1, x-h*.47, y+h*.47, x, y, x+h*.42, y+h*.37, x+h*.12, y+h*.29, x+h*.075, y+h*.42, x-h*.05, y+h*.2, x-h*.31, y+h*.44, x-h*.24, y+h*.31)
		s.poly(0xb8dded, x, y, x+h*.42, y+h*.37, x+h*.12, y+h*.29, x+h*.07, y+h*.42)
	}
	s.ridge(0x397b81, shore-11, 14, 2)
	for x := 0.; x < s.w; x += s.between(2, 6) {
		s.pine(x, shore, s.between(3, 17), 0x165865)
	}
	s.lake(shore, 0x7fd5c6, 0x267b99)
	x := s.w * s.between(.36, .66)
	s.poly(0xfdf4d5, x, shore-7, x, shore+19, x-15, shore+19)
	s.poly(0xf78a50, x+1, shore, x+1, shore+19, x+12, shore+19)
	s.poly(0x153949, x-17, shore+20, x+15, shore+20, x+10, shore+24, x-12, shore+24)
	for _, edge := range []float64{0, s.w} {
		s.oval(0x1d4853, edge, s.h+8, 95, 28)
		for range 9 {
			d := s.between(0, 75)
			s.pine(math.Abs(edge-d), s.h-9, s.between(30, 89)-d*.28, 0x103944)
		}
	}
}

func (s *scene) dunes() {
	s.sky(0xe86c56, 0xffe9a8)
	x, y := s.w*s.between(.23, .47), s.h*.4
	s.oval(0xffdf8f, x, y, 40, 40)
	s.oval(0xfff1bc, x, y, 33, 33)
	for range 12 {
		s.oval(0xffcc8b, s.between(0, s.w), s.between(10, y+18), s.between(9, 37), s.between(.45, 1.6))
	}
	s.ridge(0xdd7351, s.h*.59, 16, 1.7)
	for x := s.between(-20, 30); x < s.w+6; x += s.between(54, 117) {
		h := s.between(27, 69)
		y := s.h*.69 - h
		s.poly(0xc55a44, x-40, y+h, x-16, y+h*.6, x-11, y+7, x-5, y+7, x-3, y, x+19, y, x+26, y+h*.72, x+48, y+h)
		s.poly(0x983f48, x+12, y, x+19, y, x+26, y+h*.72, x+48, y+h, x+17, y+h)
		for j := 0.; j < 3; j++ {
			s.rect(0xda7050, x-3, y+5+j*4, 14-j*3, 1.4)
		}
	}
	s.ridge(0xf7a553, s.h*.61, 11, .2)
	s.ridge(0xc85743, s.h*.73, 16, .2)
	s.ridge(0xe47c45, s.h*.79, 16, .2)
	s.ridge(0x693951, s.h*.9, 12, .35)
	for i := 0.; i < 3; i++ {
		x := s.w * (.1 + .36*i + s.between(-.06, .06))
		y := s.h * .97
		h := s.between(22, 48)
		if i == 2 {
			h += 34
		}
		for _, side := range []float64{-1, 1} {
			mid := y - h*s.between(.28, .53)
			s.line(0x39324b, x, mid, x+side*h*.2, mid-2, h*.09)
			s.line(0x39324b, x+side*h*.2, mid-2, x+side*h*.2, mid-h*.22, h*.09)
		}
		s.line(0x39324b, x, y+8, x, y-h, h*.135)
		s.line(0xaf5740, x-h*.043, y-h*.48, x-h*.043, y-h*.93, 1.4)
	}
}

func (s *scene) balloons() {
	s.sky(0x52bbd7, 0xffedbe)
	s.clouds(0xfffbe7)
	s.ridge(0x499996, s.h*.56, 9, 1.8)
	s.ridge(0x77b76c, s.h*.62, 15, 0)
	s.ridge(0xe7ce60, s.h*.7, 14, 0)
	s.ridge(0x5fa854, s.h*.81, 17, 0)
	s.ridge(0x246e57, s.h*.94, 13, 0)
	for range 45 {
		x, y := s.between(0, s.w), s.h-s.between(0, 17)
		s.oval(0xffec87, x, y, 1.7, 1.2)
		s.oval(0xf2ae58, x+2, y+2, 1.1, .9)
	}
	for i, c := range []uint32{0xf9a342, 0xd95966, 0x5084bc, 0xec5942} {
		x := s.w * (.14 + float64(i)*.23 + s.between(-.045, .045))
		y, r := s.between(26, 79), s.between(9, 15)
		if i == 1 {
			y, r = s.between(40, 61), s.between(24, 31)
		}
		s.line(0x6b4a49, x-r*.24, y+r*1.26, x-r*.15, y+r*1.68, 1)
		s.line(0x6b4a49, x+r*.24, y+r*1.26, x+r*.15, y+r*1.68, 1)
		s.rect(0x824744, x-r*.2, y+r*1.57, r*.4, r*.27)
		for j, frac := range []float64{1, .77, .47, .21} {
			ink := c
			if j%2 != 0 {
				ink = 0xffedb4
			}
			w := r * frac
			s.oval(ink, x, y, w, r*.99)
			s.poly(ink, x-w*.9, y+r*.4, x+w*.9, y+r*.4, x+w*.2, y+r*1.36, x-w*.2, y+r*1.36)
		}
	}
}

func (s *scene) orchard() {
	s.sky(0xf0a6b6, 0xfff4c7)
	s.oval(0xffedae, s.w*.54, 51, 26, 26)
	s.ridge(0xb48da6, s.h*.58, 16, 1)
	s.ridge(0x796482, s.h*.68, 9, .5)
	x, y := s.w*s.between(.67, .78), s.h*.69
	s.line(0x473550, x, y-62, x, y-97, 2)
	for i := 0.; i < 4; i++ {
		w := 33 - i*5
		level := y - 19*i
		s.rect(0x9e434f, x-w*.5, level-12, w, 12)
		for j := -1.; j <= 1; j++ {
			s.rect(0xffc582, x+j*w*.3-1.5, level-10, 3, 7)
		}
		s.poly(0x493655, x-w, level-19, x-w*.62, level-18, x, level-26, x+w*.62, level-18, x+w, level-19, x+w*.66, level-12, x-w*.66, level-12)
	}
	s.lake(y, 0xd59ca1, 0x7b6e9b)
	s.oval(0x492d50, x, y, 71, 6)
	for _, edge := range []float64{0, s.w} {
		branch := s.w * .26
		if edge == s.w {
			branch *= -.64
		}
		s.line(0x55314d, edge, 72, edge+branch, 12, 9)
		s.line(0x55314d, edge, 37, edge+branch*1.4, 28, 4)
		for i, c := range []uint32{0xc9527a, 0xf185a1, 0xffb5c0, 0xffd5d6} {
			for range 48 {
				d := s.between(0, 1.45)
				r := s.between(5, 14) - float64(i)
				s.oval(c, edge+d*branch, s.between(-8, 61-20*d)-float64(i)*5, r, r*.81)
			}
		}
	}
	for range 37 {
		s.oval(0xffdae1, s.between(0, s.w), s.between(0, s.h), s.between(1, 3), 1)
	}
	s.ridge(0x5e3859, s.h*.98, 9, 1)
}
