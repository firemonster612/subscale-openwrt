// Package oracle compares login QR matrices and PNG dimensions against the pinned Go encoder.
package oracle

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"math/rand"
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

const fieldPixels fieldName = "pixels"

func init() {
	registerOp(oracleOp{
		name:        "qr",
		requestKeys: []fieldName{fieldHex},
		replyKeys:   []fieldName{fieldPixels},
		generate:    generateQR,
		reference:   referenceQR,
		accept:      decodeQR,
	})
}

func generateQR(r *rand.Rand) fields {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/-_.:?&=%"
	var url strings.Builder
	url.WriteString("https://login.tailscale.com/a/")
	n := r.Intn(512 - url.Len())
	pool := alphabet
	switch r.Intn(4) {
	case 0:
		pool = "0123456789"
	case 1:
		pool = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	case 2:
		pool = "abcdef0123456789"
	}
	for i := 0; i < n; i++ {
		url.WriteByte(pool[r.Intn(len(pool))])
	}
	return encoded([]byte(url.String()))
}

func referenceQR(f fields) fields {
	q, err := qrcode.New(string(unhex(f.get(fieldHex))), qrcode.Medium)
	if err != nil {
		return fail("invalid")
	}
	return fields{values: fieldValues{fieldPixels: qrPixels(q.Image(128))}}
}

func qrPixels(img image.Image) string {
	pixels := make([]byte, 0, img.Bounds().Dx()*img.Bounds().Dy()*4)
	for y := img.Bounds().Min.Y; y < img.Bounds().Max.Y; y++ {
		for x := img.Bounds().Min.X; x < img.Bounds().Max.X; x++ {
			r, g, b, a := img.At(x, y).RGBA()
			pixels = append(pixels, byte(r>>8), byte(g>>8), byte(b>>8), byte(a>>8))
		}
	}
	return fmt.Sprintf("%dx%d:%x", img.Bounds().Dx(), img.Bounds().Dy(), sha256.Sum256(pixels))
}

func decodeQR(_, _, got fields) fields {
	var value struct{ QR string }
	if err := json.Unmarshal(unhex(got.get(fieldHex)), &value); err != nil {
		return fail(err.Error())
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value.QR, "data:image/png;base64,"))
	if err != nil {
		return fail(err.Error())
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		return fail(err.Error())
	}
	return fields{values: fieldValues{fieldPixels: qrPixels(img)}}
}
