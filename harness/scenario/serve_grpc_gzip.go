// Exercise the h2c transport's compression negotiation through Serve.

package scenario

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
)

func serveGRPCGzip(w http.ResponseWriter, req *http.Request) {
	encoding := "gzip"
	if req.Header.Get("Range") != "" {
		encoding = ""
	}
	if req.Header.Get("Accept-Encoding") != encoding || req.Header.Get("User-Agent") != "" {
		http.Error(w, fmt.Sprintf("gzip request headers %v", req.Header), http.StatusBadRequest)
		return
	}
	if encoding == "" {
		return
	}
	var wire bytes.Buffer
	for _, value := range []byte{'x', 'y'} {
		zip := gzip.NewWriter(&wire)
		_, _ = zip.Write(grpcMessage(12*1024, value))
		_ = zip.Close()
	}
	w.Header().Set("Content-Encoding", "gzip")
	w.Header().Set("Content-Length", fmt.Sprint(wire.Len()))
	w.Header().Set("Content-Type", "application/grpc")
	half := wire.Len() / 2
	_, _ = w.Write(wire.Next(half))
	w.(http.Flusher).Flush()
	_, _ = w.Write(wire.Bytes())
}

func serveGRPCEncoding(ctx context.Context, client *http.Client) error {
	for _, header := range []string{"", "Accept-Encoding", "Range"} {
		if err := serveGRPCEncodingCase(ctx, client, header); err != nil {
			return err
		}
	}
	return nil
}

func serveGRPCEncodingCase(ctx context.Context, client *http.Client, header string) error {
	req, err := http.NewRequestWithContext(ctx, "POST", "https://node1.tail.test:8443/tcp/Gzip", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("User-Agent", "")
	switch header {
	case "Accept-Encoding":
		req.Header.Set(header, "gzip")
	case "Range":
		req.Header.Set(header, "bytes=0-99")
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return fail("compression request with %q: %s %q", header, resp.Status, body)
	}
	if header == "Range" {
		return nil
	}
	var body io.Reader = resp.Body
	encoding := resp.Header.Get("Content-Encoding")
	if header == "" {
		if encoding != "" || resp.ContentLength != -1 {
			return fail("auto gzip headers: encoding %q, length %d", encoding, resp.ContentLength)
		}
	} else {
		if encoding != "gzip" || resp.ContentLength <= 0 {
			return fail("explicit gzip headers: encoding %q, length %d", encoding, resp.ContentLength)
		}
		zip, err := gzip.NewReader(resp.Body)
		if err != nil {
			return err
		}
		defer zip.Close()
		body = zip
	}
	for _, value := range []byte{'x', 'y'} {
		if err := serveGRPCReadMessage(body, grpcMessage(12*1024, value)); err != nil {
			return err
		}
	}
	if n, err := io.Copy(io.Discard, body); err != nil || n != 0 {
		return fail("gzip response end: %d extra bytes, %v", n, err)
	}
	return nil
}
