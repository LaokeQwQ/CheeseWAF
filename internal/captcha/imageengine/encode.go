package imageengine

import (
	"bytes"
	"encoding/base64"
	"image"
	"image/png"
)

// Keep a small, bounded set of compression buffers for standard-sized
// challenge images. Separate levels let zlib reuse the matching writer.
// A full pool is never a reason to queue or block a request.
type pngBuffers chan *png.EncoderBuffer

func (p pngBuffers) Get() *png.EncoderBuffer {
	select {
	case b := <-p:
		return b
	default:
		return nil
	}
}

func (p pngBuffers) Put(b *png.EncoderBuffer) {
	select {
	case p <- b:
	default:
	}
}

var defaultPNGPool, fastPNGPool = make(pngBuffers, 2), make(pngBuffers, 2)

func PNGBytes(src image.Image, limits Limits) ([]byte, error) {
	return encodePNG(src, limits, png.DefaultCompression)
}

func encodePNG(src image.Image, limits Limits, compression png.CompressionLevel) ([]byte, error) {
	if src == nil || src.Bounds().Empty() {
		return nil, ErrInvalidImage
	}
	limits = limits.normalized()
	if err := limits.validateDimensions(src.Bounds().Dx(), src.Bounds().Dy()); err != nil {
		return nil, err
	}
	var buffer bytes.Buffer
	buffer.Grow(min(limits.MaxEncodedBytes, 64<<10))
	encoder := png.Encoder{CompressionLevel: compression}
	// A reused encoder can retain the last source. Do not pin an arbitrary
	// backing store (e.g. a small subimage of a large uploaded asset).
	if rgba, ok := src.(*image.RGBA); ok && cap(rgba.Pix) <= 1<<20 && rgba.Rect.Min == (image.Point{}) && rgba.Stride == 4*rgba.Rect.Dx() {
		encoder.BufferPool = defaultPNGPool
		if compression == png.BestSpeed {
			encoder.BufferPool = fastPNGPool
		}
	}
	if err := encoder.Encode(&limitedBuffer{Buffer: &buffer, Remaining: limits.MaxEncodedBytes}, src); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func PNGDataURI(src image.Image, limits Limits) (string, error) {
	return pngDataURI(src, limits, png.DefaultCompression)
}

// FastPNGDataURI trades compression ratio for reduced CPU on noisy challenge
// backgrounds. It enforces the same byte and pixel limits as PNGDataURI.
func FastPNGDataURI(src image.Image, limits Limits) (string, error) {
	return pngDataURI(src, limits, png.BestSpeed)
}

func pngDataURI(src image.Image, limits Limits, compression png.CompressionLevel) (string, error) {
	data, err := encodePNG(src, limits, compression)
	if err != nil {
		return "", err
	}
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(data), nil
}

type limitedBuffer struct {
	Buffer    *bytes.Buffer
	Remaining int
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > w.Remaining {
		return 0, ErrResourceLimit
	}
	n, err := w.Buffer.Write(p)
	w.Remaining -= n
	return n, err
}
