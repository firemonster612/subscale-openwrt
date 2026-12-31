// Compare the pinned browser assets and their cache and encoding headers.

package scenario

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"subscale/harness/memory"
	"subscale/harness/sys"

	"golang.org/x/sys/unix"
)

const webIndexHash = "7b5d84ac57ad7f2f1c342732f659559b0b1e21a79b650f16c67bdc3a1e5a9637"

func (p webClientProbe) checkAssets(manage bool) error {
	for _, asset := range []struct {
		path, mime, identity, compressed string
		size                             int
	}{
		{"/", "text/html; charset=utf-8", webIndexHash, "", 1796},
		{"/index.html", "text/html; charset=utf-8", webIndexHash, "", 1796},
		{"/assets/missing", "text/html; charset=utf-8", webIndexHash, "", 1796},
		{"/assets/index-BbgPCR4_.js", "text/javascript; charset=utf-8",
			"9427b61e93f124bbea9756f5a5022c1c3f2b29ddfe6fd79f65ddb7dd647b17a0",
			"1783978e84f76845d53fc23fa12169ef7b36d237a2a010b2b834721b7b88e00e", 284557},
		{"/assets/index-UKv3Effy.css", "text/css; charset=utf-8",
			"6158b0c2d0b0755b072d01abd89dbbb5f0a639073d99bbd586ed846ce2472461",
			"703babdf3c5b9a449fde743aec256a1366ee7c21a4e7a80417fe07122df83cbd", 43541},
		{"/assets/Inter.var.latin-Dxq58mVK.woff2", "font/woff2",
			"39e72c0794c12f2dbb14a0f61ca946b535f795b1478fcf795bd26e5cb52ded34", "", 37780},
	} {
		formats := []string{"", "zstd"}
		if asset.compressed != "" {
			formats = append(formats, "zstd;q=0")
		}
		for _, accept := range formats {
			digest, encoding := asset.identity, ""
			if accept == "zstd" && asset.compressed != "" {
				digest, encoding = asset.compressed, "zstd"
			}
			cache := ""
			if asset.path != "/" && asset.path != "/index.html" && asset.path != "/assets/missing" {
				cache = "public, max-age=31535996"
			}
			length := ""
			if encoding == "" {
				length = strconv.Itoa(asset.size)
			}
			headers := map[string]string{
				"Content-Type":     asset.mime,
				"Content-Length":   length,
				"Content-Encoding": encoding,
				"Vary":             "Accept-Encoding",
				"Cache-Control":    cache,
				"Accept-Ranges":    "bytes",
			}
			res, body, err := p.request(p.ctx, "GET", asset.path, "", "Accept-Encoding: "+accept)
			if err != nil {
				return err
			}
			if res.StatusCode != http.StatusOK {
				return fail("web asset %s with %q: HTTP %d", asset.path, accept, res.StatusCode)
			}
			got := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
			if got != digest {
				return fail("web asset %s with %q: SHA-256 %s, want %s", asset.path, accept, got, digest)
			}
			for field, want := range headers {
				if got := res.Header.Get(field); got != want {
					return fail("web asset %s with %q: %s %q, want %q", asset.path, accept, field, got, want)
				}
			}
			if err := webSecurityHeaders(res, manage); err != nil {
				return err
			}
			p.record(fmt.Sprintf("asset %s encoding=%q", asset.path, accept), []any{got, headers})
		}
	}
	return p.checkAssetRange()
}

func (p webClientProbe) checkAssetRange() error {
	const path = "/assets/index-BbgPCR4_.js"
	full, body, err := p.request(p.ctx, "GET", path, "")
	if err != nil || full.StatusCode != http.StatusOK || len(body) != 284557 {
		return fail("fetch full JS for range comparison: %v", err)
	}
	const start, end = 132000, 132473
	res, part, err := p.request(p.ctx, "GET", path, "", "Range: bytes=132000-132473")
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusPartialContent ||
		res.Header.Get("Content-Range") != "bytes 132000-132473/284557" || part != body[start:end+1] {
		return fail("web asset range: HTTP %d, Content-Range %q, %d bytes",
			res.StatusCode, res.Header.Get("Content-Range"), len(part))
	}
	return nil
}

// Keep four identity responses in flight before draining any of their bodies.
func (p webClientProbe) checkSlowAssets() error {
	const prefix = 192 << 10
	host := strings.TrimPrefix(p.base, "http://")
	ctx, cancel := context.WithTimeout(p.ctx, 10*time.Second)
	defer cancel()
	return sys.InNetnsThread(p.nodes[0].netns(), func() error {
		dialer := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var sockErr error
			err := c.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 4096)
			})
			if err != nil {
				return err
			}
			return sockErr
		}}
		var replies [4]*http.Response
		for i := range replies {
			conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(host, "80"))
			if err != nil {
				return err
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, err := fmt.Fprintf(conn, "GET /assets/index-BbgPCR4_.js HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
				return err
			}
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				return err
			}
			defer res.Body.Close()
			if res.StatusCode != 200 {
				return fail("slow web asset: HTTP %d", res.StatusCode)
			}
			replies[i] = res
		}
		for _, res := range replies {
			if _, err := io.CopyN(io.Discard, res.Body, prefix); err != nil {
				return err
			}
		}
		if n := p.nodes[0]; n.memory != nil {
			data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", n.cmd.Process.Pid))
			if err != nil {
				return err
			}
			rss, err := memory.ParseStatus(string(data))
			if err != nil {
				return err
			}
			fmt.Printf("web assets with four slow readers: RssAnon %d kB, VmHWM %d kB\n", rss.RSSAnon, rss.VMHWM)
			if err := rss.CheckAgainst(n.ceiling); err != nil {
				return fmt.Errorf("with four slow web readers: %w", err)
			}
		}
		for _, res := range replies {
			n, err := io.Copy(io.Discard, res.Body)
			if err != nil || n != 284557-prefix {
				return fail("slow web asset: %d bytes, %v", n, err)
			}
		}
		return nil
	})
}
