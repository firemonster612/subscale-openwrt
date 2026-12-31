// Replay the DAV property methods and check a streamed listing under the child RSS monitor.

package scenario

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const drivePropertyFile = "résumé & <'\".txt"

func propertyCases() []driveCase {
	find := func(name, path, depth, request string, sort bool) driveCase {
		if request != "" {
			request = `<D:propfind xmlns:D="DAV:" xmlns:e="urn:a&amp;b">` + request + `</D:propfind>`
		}
		return driveCase{name: name, method: "PROPFIND", path: path, header: driveHeader("Depth", depth),
			body: request, code: 207, sortProperties: sort, chunked: name == "find-named"}
	}
	patch := func(name, path, ops string, code int) driveCase {
		return driveCase{name: name, method: "PROPPATCH", path: path, code: code,
			body: `<D:propertyupdate xmlns:D="DAV:" xmlns:e="urn:a&amp;b">` + ops + `</D:propertyupdate>`}
	}
	const named = `<D:prop><D:getetag/><e:cost/><D:lockdiscovery/><D:getcontenttype/><D:resourcetype/>
		<D:creationdate/><D:getcontentlength/><D:displayname/><D:getlastmodified/><D:supportedlock/>
		<plain/><xml:custom/></D:prop>`
	const path = driveDocs + "/properties/sub"
	const file = path + "/r%C3%A9sum%C3%A9%20&%20%3C%27%22.txt"
	return []driveCase{
		find("find-empty-allprop", driveHello, "0", "", true),
		find("find-named", driveHello, "1", named, false),
		find("find-root-displayname", driveDocs, "0", "<D:prop><D:displayname/></D:prop>", false),
		find("find-allprop-include", file, "0", "<D:allprop/><D:include><e:cost/><D:getetag/><e:cost/></D:include>", true),
		find("find-propname", driveDocs+"/properties", "1", "<D:propname/>", true),
		find("find-directory-and-file", path, "1", named, false),
		find("find-infinity", driveDocs+"/properties", "infinity", named, false),
		find("find-default-infinity", driveDocs+"/properties", "", "<D:propname/>", true),
		{name: "find-invalid-depth", method: "PROPFIND", path: driveHello, header: driveHeader("Depth", "2"), code: 400},
		{name: "find-invalid-body", method: "PROPFIND", path: driveHello, body: "<invalid/>", code: 400},
		{name: "find-missing", method: "PROPFIND", path: driveDocs + "/absent", code: 404},
		patch("patch-dead", file, `<D:set><D:prop><e:cost><e:currency>2</e:currency></e:cost></D:prop></D:set>
			<D:remove><D:prop><plain/></D:prop></D:remove>`, 207),
		patch("patch-protected", file, `<D:set><D:prop><e:cost/><D:displayname>new</D:displayname></D:prop></D:set>
			<D:remove><D:prop><D:lockdiscovery/><e:old/></D:prop></D:remove>`, 207),
		patch("patch-protected-only", path, "<D:remove><D:prop><D:creationdate/></D:prop></D:remove>", 207),
		patch("patch-directory-dead", path, "<D:remove><D:prop><e:cost/></D:prop></D:remove>", 500),
		patch("patch-no-op", file, "", 207),
		patch("patch-remove-with-value", file, "<D:remove><D:prop><e:cost>1</e:cost></D:prop></D:remove>", 400),
		find("find-after-patch", file, "0", named, false),
	}
}

func (c driveClient) properties(ctx context.Context, root string, lines *strings.Builder) error {
	dir := filepath.Join(root, "properties", "sub")
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	file := filepath.Join(dir, drivePropertyFile)
	if err := os.WriteFile(file, []byte("DAV fixture\n"), 0644); err != nil {
		return err
	}
	fixed, err := http.ParseTime(driveFixedDate)
	if err != nil {
		return err
	}
	for _, name := range []string{file, dir, filepath.Dir(dir)} {
		if err := os.Chtimes(name, fixed, fixed); err != nil {
			return err
		}
	}
	for _, tc := range propertyCases() {
		response, err := c.request(ctx, tc)
		if err != nil {
			return err
		}
		fmt.Fprintf(lines, "%s: %s\n", tc.name, response)
	}
	return c.listMany(ctx, root, lines)
}

var driveResponseElement = regexp.MustCompile("(?s)<D:response>.*?</D:response>")

func sortDriveResponses(data []byte) []byte {
	elements := driveResponseElement.FindAll(data, -1)
	slices.SortFunc(elements, bytes.Compare)
	return driveResponseElement.ReplaceAllFunc(data, func([]byte) []byte {
		next := elements[0]
		elements = elements[1:]
		return next
	})
}

// Reorder only complete property elements. The transcript keeps their original XML bytes.
func sortDriveProperties(data []byte) ([]byte, error) {
	const open, close = "<D:prop>", "</D:prop>"
	for at := 0; ; {
		begin := bytes.Index(data[at:], []byte(open))
		if begin < 0 {
			return data, nil
		}
		begin += at + len(open)
		end := bytes.Index(data[begin:], []byte(close))
		if end < 0 {
			return nil, fail("missing closing DAV prop element")
		}
		end += begin
		d := xml.NewDecoder(bytes.NewReader(data[begin:end]))
		var elements [][]byte
		for offset := 0; offset < end-begin; {
			token, err := d.Token()
			if _, ok := token.(xml.StartElement); err != nil || !ok {
				return nil, fail("invalid DAV property token %v: %v", token, err)
			}
			if err := d.Skip(); err != nil {
				return nil, err
			}
			next := int(d.InputOffset())
			elements = append(elements, data[begin+offset:begin+next])
			offset = next
		}
		slices.SortFunc(elements, bytes.Compare)
		copy(data[begin:end], bytes.Join(elements, nil))
		at = end + len(close)
	}
}

func (c driveClient) listMany(ctx context.Context, root string, lines *strings.Builder) error {
	const entries = 2000
	dir := filepath.Join(root, "many-properties")
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	for i := range entries {
		if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(i)), []byte("x"), 0644); err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, "PROPFIND", "http://"+c.addr+c.expand(driveDocs)+"/many-properties", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Depth", "1")
	res, err := c.client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 207 {
		return fail("2,000-entry PROPFIND: %s", res.Status)
	}
	var seen [entries]bool
	decoder := xml.NewDecoder(res.Body)
	count := 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if start, ok := token.(xml.StartElement); ok && start.Name == (xml.Name{Space: "DAV:", Local: "href"}) {
			var href string
			if err := decoder.DecodeElement(&href, &start); err != nil {
				return err
			}
			if href == "/many-properties/" && count == 0 {
				count++
				continue
			}
			suffix, ok := strings.CutPrefix(href, "/many-properties/")
			i, err := strconv.Atoi(suffix)
			if !ok || err != nil || i < 0 || i >= entries || seen[i] {
				return fail("unexpected listing href %q", href)
			}
			seen[i] = true
			count++
		}
	}
	if count != entries+1 {
		return fail("listing returned %d hrefs, want %d", count, entries+1)
	}
	fmt.Fprintf(lines, "Depth 1 allprop: directory and %d distinct children\n", entries)
	return nil
}

func (c driveClient) deepProperties(ctx context.Context, root string, pid int, lines *strings.Builder) error {
	const depth = 310
	const tree = "/deep-properties"
	branch := tree + strings.Repeat("/dir", depth)
	if err := os.MkdirAll(filepath.Join(root, branch), 0755); err != nil {
		return err
	}
	leaf := branch + "/leaf"
	if err := os.WriteFile(filepath.Join(root, leaf), []byte("long path"), 0644); err != nil {
		return err
	}
	// Reading the child's own unmapped page at offset zero fails with EIO, even as root.
	if err := os.Symlink("/proc/self/mem", filepath.Join(root, branch, "unreadable")); err != nil {
		return err
	}

	res, err := c.limitedPropfind(ctx, pid, tree)
	if err != nil {
		return err
	}
	if count := strings.Count(res, "<D:href>"); count != depth+2 ||
		!strings.Contains(res, "<D:href>"+leaf+"</D:href>") || strings.Contains(res, "/unreadable</D:href>") {
		return fail("deep PROPFIND: got %d hrefs, want %d including the leaf and excluding the unreadable file", count, depth+2)
	}
	if _, err := c.request(ctx, driveCase{name: "GET long listed href", method: "GET",
		path: driveDocs + leaf, code: 200, wallClock: true}); err != nil {
		return err
	}
	fmt.Fprintf(lines, "PROPFIND with 256 fds: %d directories, long leaf served, unreadable file skipped\n", depth+1)
	return nil
}

func (c driveClient) limitedPropfind(ctx context.Context, pid int, tree string) (string, error) {
	var saved unix.Rlimit
	if err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, nil, &saved); err != nil {
		return "", err
	}
	limit := unix.Rlimit{Cur: 256, Max: saved.Max}
	if err := unix.Prlimit(pid, unix.RLIMIT_NOFILE, &limit, nil); err != nil {
		return "", err
	}
	response, err := c.request(ctx, driveCase{name: "deep PROPFIND", method: "PROPFIND", path: driveDocs + tree,
		code: 207, body: `<propfind xmlns="DAV:"><prop><getcontenttype/></prop></propfind>`})
	if restore := unix.Prlimit(pid, unix.RLIMIT_NOFILE, &saved, nil); restore != nil {
		return "", restore
	}
	return response, err
}
