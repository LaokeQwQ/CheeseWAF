package response

import (
	"bytes"
	"testing"

	"github.com/LaokeQwQ/CheeseWAF/internal/config"
)

// Keep this independent of socket timing and buffer allocation. Both texts
// contain ordinary words that begin with the default rules' first letters.
func BenchmarkInspectProductResponse(b *testing.B) {
	in, err := New(config.Default().Sites[0].WAF.Response)
	if err != nil || !in.Enabled() {
		b.Fatalf("inspector: %v", err)
	}
	for _, tc := range []struct {
		name, text string
		size       int
	}{
		{"small", "product price, state: available; ", 1024},
		{"large", "<section><p>Green tea</p><span>in stock</span></section>", 128 << 10},
		{"unicode", "商品名称：绿茶；price: 32; order confirmed. ", 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			body := bytes.Repeat([]byte(tc.text), 1+tc.size/len(tc.text))[:tc.size]
			b.SetBytes(int64(len(body)))
			b.ReportAllocs()
			for b.Loop() {
				if in.Inspect(body) != nil {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}
