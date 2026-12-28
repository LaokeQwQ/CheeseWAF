package captcha

import (
	"encoding/json"
	"image"
	"image/color"
	mrand "math/rand"
	"strings"
	"testing"
	"time"
)

func TestImageDefaultsAndCompactCards(t *testing.T) {
	if got := normalizeImageOptions(ImageOptions{}).Length; got != 4 {
		t.Fatalf("default code length = %d", got)
	}
	for n := 4; n <= 8; n++ {
		if got := normalizeImageOptions(ImageOptions{Length: n}).Length; got != n {
			t.Fatalf("explicit length %d changed to %d", n, got)
		}
	}
	if url, err := renderImageCaptcha(120, 48, "0123", "compact-card"); err != nil || !strings.HasPrefix(url, "data:image/png;base64,") {
		t.Fatalf("compact card failed: %v", err)
	}
}

func TestImageRejectsOversizedTokenAndAnswer(t *testing.T) {
	opts := ImageOptions{Secret: "image-test-secret", ClientKey: "client"}
	if VerifyImage(opts, ImagePayload{Token: strings.Repeat("x", imageMaxTokenEncodedBytes+1), Answer: "1234"}) {
		t.Fatal("oversized image token verified")
	}
	if VerifyImage(opts, ImagePayload{Token: "token", Answer: strings.Repeat("1", imageMaxAnswerBytes+1)}) {
		t.Fatal("oversized image answer verified")
	}
	if data, ok, err := RenderImageAudio(opts, strings.Repeat("x", imageMaxTokenEncodedBytes+1)); err != nil || ok || data != nil {
		t.Fatalf("oversized audio token result = %v, %v, %v", len(data), ok, err)
	}
}

func TestImageChallengeVerifiesAnswerAndRendersAudio(t *testing.T) {
	now := time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC)
	opts := ImageOptions{
		Secret:    "image-secret",
		Purpose:   "waf-bot-image",
		ClientKey: "203.0.113.20\nbrowser",
		Path:      "/protected",
		TTL:       2 * time.Minute,
		Width:     220,
		Height:    86,
		Length:    6,
		Now:       func() time.Time { return now },
	}
	challenge, err := NewImageChallenge(opts)
	if err != nil {
		t.Fatalf("new image challenge: %v", err)
	}
	if !strings.HasPrefix(challenge.Image, "data:image/png;base64,") {
		t.Fatalf("expected png data url, got %q", challenge.Image[:min(32, len(challenge.Image))])
	}
	raw, err := json.Marshal(challenge)
	if err != nil {
		t.Fatalf("marshal challenge: %v", err)
	}
	if strings.Contains(string(raw), "audio") {
		t.Fatalf("image challenge must not inline audio data or answer-derived audio URLs: %s", raw)
	}
	token, ok := openImageToken(opts, challenge.Token)
	if !ok {
		t.Fatal("expected token to decrypt with matching options")
	}
	if !VerifyImage(opts, ImagePayload{Token: challenge.Token, Answer: token.Answer}) {
		t.Fatal("expected correct image answer to verify")
	}
	if VerifyImage(opts, ImagePayload{Token: challenge.Token, Answer: token.Answer + "1"}) {
		t.Fatal("expected wrong image answer to fail")
	}
	audio, ok, err := RenderImageAudio(opts, challenge.Token)
	if err != nil {
		t.Fatalf("render image audio: %v", err)
	}
	if !ok || len(audio) < 44 || string(audio[:4]) != "RIFF" || string(audio[8:12]) != "WAVE" {
		t.Fatalf("expected wav audio for valid token, ok=%v len=%d", ok, len(audio))
	}
	expired := opts
	expired.Now = func() time.Time { return now.Add(3 * time.Minute) }
	if VerifyImage(expired, ImagePayload{Token: challenge.Token, Answer: token.Answer}) {
		t.Fatal("expected expired image token to fail")
	}
	if _, ok, err := RenderImageAudio(expired, challenge.Token); err != nil || ok {
		t.Fatalf("expected expired audio token to fail, ok=%v err=%v", ok, err)
	}
}

func TestImageDigitsKeepSpaceBetweenCells(t *testing.T) {
	rng := mrand.New(mrand.NewSource(11))
	for _, size := range []image.Point{{18, 60}, {34, 86}, {54, 60}, {146, 260}} {
		canvas := image.NewRGBA(image.Rect(0, 0, size.X+4, size.Y+4))
		cell := canvas.Bounds().Inset(2)
		for digit := 0; digit <= 9; digit++ {
			for i := 0; i < 12; i++ {
				clear(canvas.Pix)
				drawDigitNoisy(canvas, digit, cell, color.RGBA{A: 255}, rng)
				ink := 0
				for y := 0; y < size.Y+4; y++ {
					for x := 0; x < size.X+4; x++ {
						if canvas.RGBAAt(x, y).A == 0 {
							continue
						}
						if !image.Pt(x, y).In(cell.Inset(1)) {
							t.Fatalf("digit %d escapes %v inset", digit, size)
						}
						ink++
					}
				}
				if ink < 40 {
					t.Fatalf("digit %d has too little ink in %v", digit, size)
				}
			}
		}
	}
}

func TestImageAudioIsBoundToItsChallengeContext(t *testing.T) {
	base := ImageOptions{
		Secret: "audio-context-secret", Purpose: "waf-bot-image", ClientKey: "client-a", Path: "/login",
		Length: 4, Now: func() time.Time { return time.Date(2026, 8, 22, 10, 0, 0, 0, time.UTC) },
	}
	challenge, err := NewImageChallenge(base)
	if err != nil {
		t.Fatal(err)
	}
	for name, altered := range map[string]ImageOptions{
		"purpose": func() ImageOptions { next := base; next.Purpose = "other"; return next }(),
		"client":  func() ImageOptions { next := base; next.ClientKey = "client-b"; return next }(),
		"path":    func() ImageOptions { next := base; next.Path = "/other"; return next }(),
		"secret":  func() ImageOptions { next := base; next.Secret = "different-secret"; return next }(),
	} {
		t.Run(name, func(t *testing.T) {
			if audio, ok, err := RenderImageAudio(altered, challenge.Token); err != nil || ok || audio != nil {
				t.Fatalf("challenge audio escaped context: len=%d ok=%v err=%v", len(audio), ok, err)
			}
		})
	}
}
