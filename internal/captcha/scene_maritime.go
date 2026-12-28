package captcha

// coast layers the sunset behind two headlands. The broken reflection follows
// the sun, while the boat and the flock have independent positions.
func (s *scene) coast() {
	w, h := s.w, s.h
	horizon := h * s.between(.58, .63)
	s.sky(0x777eb1, 0xffcd92)
	sun := w * s.between(.23, .36)
	r := s.between(20, 26)
	s.oval(0xffbe80, sun, horizon-19, r+3, r+3)
	s.oval(0xffdf99, sun, horizon-19, r, r)
	for i := 0; i < 9; i++ {
		x, y := s.between(0, w), s.between(12, horizon-19)
		d := s.between(14, 40)
		c := sceneMix(0xffc4ae, 0xffdcaa, y/horizon)
		s.poly(c, x-d, y, x-d*.32, y-2, x, y-5, x+d*.3, y-2, x+d, y, x, y+1)
		s.rect(c, x-d*.6, y+3, d*.7, 1)
	}
	for i := 0; i < 4; i++ {
		x, y := w*.4+float64(i)*13, s.between(22, 46)
		d := s.between(4, 8)
		s.poly(0x504a70, x-d, y-2, x-d*.46, y-2, x, y, x+d*.4, y-3, x+d, y-4, x+d*.45, y-2, x, y+2, x-d*.5, y-1)
	}
	s.poly(0xb07e91, 0, horizon-27, .12*w, horizon-19, .21*w, horizon-7, .31*w, horizon-3, .33*w, horizon, 0, horizon)
	s.poly(0x75688a, 0, horizon-18, .07*w, horizon-14, .1*w, horizon-8, .19*w, horizon, 0, horizon)
	s.poly(0x92738c, w, horizon-43, .78*w, horizon-24, .66*w, horizon-9, .49*w, horizon, w, horizon)

	// Cut-paper bands of water, with longer ripples in the foreground.
	for row := 0; row < 12; row++ {
		t := float64(row) / 12
		y := horizon + (h-horizon)*t
		c := sceneMix(0x9392ab, 0x255f80, t)
		s.rect(c, 0, y, w, (h-horizon)/12+1)
		for j := 0; j < 6; j++ {
			s.rect(sceneMix(c, 0xffd2a1, .28), s.between(0, w), y+s.between(0, 4), s.between(4, 15)*(1+t), 1)
		}
		s.rect(sceneMix(0xffdb90, c, t), sun+s.between(-18, -4), y+1, s.between(12, 33), 1.5)
	}
	x, y := w*s.between(.43, .55), horizon+(h-horizon)*s.between(.36, .6)
	s.oval(0x647e9b, x, y+5, 20, 1.6)
	s.poly(0x443e61, x-18, y, x+17, y-1, x+11, y+4, x-13, y+4)
	s.line(0x564560, x, y, x, y-33, 1.2)
	s.poly(0xffedc2, x-1, y-32, x-2, y-3, x-15, y-3)
	s.poly(0xffb281, x+2, y-26, x+14, y-4, x+2, y-3)

	// A red-banded lighthouse and its keeper's cottage on a rocky bluff.
	x, y = w*s.between(.76, .8), horizon-12
	s.poly(0x423f60, x-16, y, x+24, y-2, w, y-10, w, h, .61*w, h, .56*w, h-8, x-25, y+36, x-32, y+27, x-26, y+7)
	s.poly(0x835769, x-16, y, x+22, y-2, x+4, y+7, x-9, y+10, x-18, y+29, x-23, y+18, x-25, y+32, x-32, y+27, x-26, y+7)
	s.poly(0xcb755e, x-27, y+8, x-16, y-2, x+21, y-4, w, y-12, w, y-6, x+8, y+2, x-12, y+3)
	s.rect(0xffd9aa, x+8, y-12, 25, 11)
	s.rect(0x685375, x+20, y-12, 13, 11)
	s.poly(0xb7484d, x+5, y-11, x+13, y-19, x+28, y-19, x+36, y-11)
	s.rect(0x51456a, x+12, y-8, 4, 7)
	s.rect(0xffba6b, x+24, y-8, 5, 4)
	s.poly(0xffe6bf, x-6, y-45, x+6, y-45, x+10, y, x-10, y)
	s.poly(0xd95750, x-7, y-34, x+7, y-34, x+8, y-23, x-8, y-23)
	s.poly(0x926377, x+2, y-45, x+6, y-45, x+10, y, x+4, y)
	s.rect(0x423953, x-9, y-47, 18, 3)
	s.rect(0x423953, x-6, y-57, 12, 10)
	s.rect(0xffcc6c, x-4, y-56, 8, 8)
	s.line(0x423953, x, y-65, x, y-48, 1.3)
	s.poly(0x9f424b, x-8, y-57, x, y-63, x+8, y-57)
	s.rect(0x51456a, x-3, y-17, 3, 6)
	s.rect(0x353451, x-12, y-1, 24, 3)
}

func (s *scene) reef() {
	w, h := s.w, s.h
	const surface, depth = 0x52cfc2, 0x123561
	s.sky(surface, depth)
	// Fan the light out from one point and fade it into the local water color.
	source := w * s.between(.14, .32)
	for _, slope := range []float64{-.45, .14, .55, 1.08, 1.42} {
		d := s.between(4, 11)
		for i := 0; i < 12; i++ {
			t := float64(i) / 12
			y, dy := h*.72*t, h*.72/12
			x := source + (y+18)*slope
			c := sceneMix(sceneMix(surface, depth, y/h), 0xc3fff0, .26*(1-t))
			s.poly(c, x, y, x+d*(1+t), y, x+dy*slope+d*(1+t+1.0/12), y+dy, x+dy*slope, y+dy)
		}
	}
	for i := 0; i < 24; i++ {
		s.oval(0x82ded0, s.between(0, w), s.between(0, 10), s.between(4, 18), s.between(.5, 1.5))
	}
	// Far ridges and the lighter sandy channel between foreground reefs.
	s.poly(0x226a82, 0, h*.49, w*.15, h*.57, w*.24, h*.72, w*.48, h*.78, w*.66, h*.67, w*.79, h*.65, w, h*.37, w, h, 0, h)
	s.poly(0x388c99, 0, h, w*.33, h*.8, w*.66, h*.77, w*.55, h*.84, w*.83, h, 0, h)
	for i := 0; i < 5; i++ {
		x := w * s.between(.06, .96)
		y := h * s.between(.48, .7)
		for j := 0; j < 4; j++ {
			r := s.between(1.2, 3.5)
			s.oval(0xa9ebe0, x, y, r, r)
			s.oval(sceneMix(surface, depth, y/h), x+.25, y+.5, r*.76, r*.76)
			x += s.between(-6, 6)
			y -= s.between(8, 16)
		}
	}

	// A school of small golden fish and a pair of striped anemonefish.
	for i := 0; i < 8; i++ {
		x := w*.62 + float64(i%4)*w*.088 + s.between(-2, 2)
		y := h*(.24+float64(i/4)*.14) + s.between(-8, 8)
		d := s.between(3.5, 6.5)
		s.poly(0xef9957, x+d*.6, y, x+d*1.9, y-d*.7, x+d*1.9, y+d*.7)
		s.oval(0xffda77, x, y, d, d*.62)
		s.oval(0x285571, x-d*.5, y-.4, .85, .85)
	}
	fish := func(x, y, k float64) {
		s.poly(0xce5c45, x-10*k, y, x-22*k, y-8*k, x-20*k, y, x-22*k, y+8*k)
		s.poly(0xe06a43, x-7*k, y-6*k, x-3*k, y-11*k, x+6*k, y-6*k)
		s.oval(0xff934e, x, y, 14*k, 8*k)
		s.poly(0xffebc2, x-9*k, y-6*k, x-6*k, y-7*k, x-7*k, y, x-6*k, y+7*k, x-9*k, y+6*k, x-10*k, y)
		s.poly(0xffebc2, x+k, y-8*k, x+5*k, y-7*k, x+3*k, y, x+5*k, y+7*k, x+k, y+8*k, x-k, y)
		s.oval(0xc45240, x-3*k, y+2*k, 4*k, 2*k)
		s.oval(0x263956, x+8*k, y-k, 1.6*k, 1.6*k)
	}
	fish(w*s.between(.29, .42), h*s.between(.27, .37), 1.18)
	fish(w*s.between(.43, .54), h*s.between(.52, .58), .8)

	// Branching coral fans grow from rocks on both sides of the channel.
	s.poly(0x154863, 0, h*.68, w*.18, h*.79, w*.31, h*.87, w*.43, h, 0, h)
	s.poly(0x113e5b, w*.59, h, w*.7, h*.85, w*.87, h*.74, w, h*.59, w, h)
	coral := func(x, y, k float64, c uint32) {
		s.line(c, x, y, x, y-31*k, 4*k)
		for i := 0; i < 5; i++ {
			side := float64(2*(i%2) - 1)
			b := y - float64(5+i*5)*k
			a := x + side*s.between(8, 16)*k
			top := b - s.between(11, 20)*k
			s.line(c, x, b, a, b-5*k, 3*k)
			s.line(c, a, b-5*k, a+side*k, top, 3*k)
		}
		s.oval(0x102f4d, x, y+4, 22*k, 8*k)
	}
	for _, x := range []float64{.15 * w, .71 * w, .98 * w} {
		for i := -3; i <= 3; i++ {
			dx := float64(i) * 7
			y := h - s.between(22, 44)
			c := sceneMix(0x13747a, 0x43b6a4, s.between(0, 1))
			s.poly(c, x-5, h, x+dx*.6-6, y+13, x+dx, y, x+dx*.6, y+14, x+5, h)
		}
	}
	coral(.09*w, .83*h, 1.12, 0xf17a69)
	coral(.23*w, .93*h, .7, 0xf8b65e)
	coral(.91*w, .79*h, 1.04, 0xe78ca1)
	coral(.79*w, .93*h, .86, 0xf78860)
}
