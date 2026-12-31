// Replay the lock lifecycle against the reference and compare HTTP headers and XML bytes.

package scenario

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

const driveLockInfo = `<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>Jane &amp; Jo <D:href>https://example.org/owner</D:href><!--owner--></D:owner></D:lockinfo>`

func driveLockCases() []driveCase {
	const file = driveDocs + "/locked%26file"
	const dir = driveDocs + "/tree"
	const aux = "/{token}/aux"
	ifHeader := driveHeader("If", "(<{lock}>)")
	unlockHeader := driveHeader("Lock-Token", "<{lock}>")
	return []driveCase{
		{name: "lock shared", method: "LOCK", path: file, code: 501,
			body: strings.ReplaceAll(driveLockInfo, "exclusive", "shared")},
		{name: "lock invalid timeout", method: "LOCK", path: file, code: 400, body: driveLockInfo,
			header: driveHeader("Timeout", "Second-4294967296")},
		{name: "lock invalid depth", method: "LOCK", path: file, code: 400, body: driveLockInfo,
			header: driveHeader("Depth", "1")},
		{name: "lock new file", method: "LOCK", path: file, code: 201, body: driveLockInfo, chunked: true,
			header: http.Header{"Depth": {"0"}, "Timeout": {"Infinite"}}},
		{name: "conflicting lock", method: "LOCK", path: file, code: 423, body: driveLockInfo},
		{name: "locked put", method: "PUT", path: file, code: 423, body: "replacement"},
		{name: "wrong if token", method: "PUT", path: file, code: 412, body: "replacement",
			header: driveHeader("If", "(<unknown>)")},
		{name: "empty resource tag on locked file", method: "PUT", path: file, code: 412, body: "replacement",
			header: driveHeader("If", "<> (<unknown>)")},
		{name: "locked delete", method: "DELETE", path: file, code: 423},
		{name: "locked proppatch", method: "PROPPATCH", path: file, code: 423,
			body: `<D:propertyupdate xmlns:D="DAV:"><D:set><D:prop><test/></D:prop></D:set></D:propertyupdate>`},
		{name: "copy from locked", method: "COPY", path: file, code: 201,
			header: driveHeader("Destination", "/lock-copy")},
		{name: "copy to locked", method: "COPY", path: driveHello, code: 423,
			header: driveHeader("Destination", "/locked%26file")},
		{name: "move from locked", method: "MOVE", path: file, code: 423,
			header: driveHeader("Destination", "/lock-move")},
		{name: "lock refresh", method: "LOCK", path: driveHello, code: 200,
			header: http.Header{"If": {"(<{lock}>)"}, "Timeout": {"Second-120, Infinite"}}},
		{name: "unlock wrong share", method: "UNLOCK", path: aux, code: 409, header: unlockHeader},
		{name: "put with lock token", method: "PUT", path: file, code: 201, body: "replacement",
			header: http.Header{"If": {"(<{lock}>)"}, "Connection": {"close"}}, wallClock: true},
		{name: "unlock different path", method: "UNLOCK", path: driveHello, code: 204, header: unlockHeader},
		{name: "unlock unknown token", method: "UNLOCK", path: file, code: 409, header: unlockHeader},
		{name: "refresh unknown token", method: "LOCK", path: file, code: 412, header: ifHeader},
		{name: "first aux lock", method: "LOCK", path: aux + "/share-lock", code: 201, body: driveLockInfo},
		{name: "release first aux lock", method: "UNLOCK", path: aux, code: 204, header: unlockHeader},
		{name: "lock existing tree", method: "LOCK", path: dir, code: 200, body: driveLockInfo},
		{name: "locked mkcol", method: "MKCOL", path: dir + "/by-token", code: 423},
		{name: "mkcol with inherited token", method: "MKCOL", path: dir + "/by-token", code: 201,
			header: driveHeader("If", "</tree/> (<unknown>) (<{lock}>)")},
		{name: "active lock discovery", method: "PROPFIND", path: dir + "/by-token", code: 207,
			header: driveHeader("Depth", "0"), body: `<D:propfind xmlns:D="DAV:"><D:prop><D:lockdiscovery/></D:prop></D:propfind>`},
		{name: "unlock tree", method: "UNLOCK", path: dir, code: 204, header: unlockHeader},
		{name: "second aux lock", method: "LOCK", path: aux + "/share-lock", code: 200, body: driveLockInfo},
		{name: "release second aux lock", method: "UNLOCK", path: aux, code: 204, header: unlockHeader},
	}
}

func (c driveClient) locks(ctx context.Context, lines *strings.Builder) error {
	var token string
	var auxToken uint64
	for _, tc := range driveLockCases() {
		tc.header = tc.header.Clone()
		for key, values := range tc.header {
			for i, value := range values {
				tc.header[key][i] = strings.ReplaceAll(value, "{lock}", token)
			}
		}
		res, body, err := c.exchange(ctx, tc)
		if err != nil {
			return err
		}
		if raw := res.Header.Get("Lock-Token"); raw != "" {
			value, bracket := strings.CutPrefix(raw, "<")
			value, end := strings.CutSuffix(value, ">")
			n, parseErr := strconv.ParseUint(value, 10, 64)
			if !bracket || !end || parseErr != nil || strconv.FormatUint(n, 10) != value || n == 0 {
				return fail("%s: malformed lock token %q", tc.name, raw)
			}
			if tc.name == "first aux lock" {
				auxToken = n
			}
			if tc.name == "second aux lock" && n != auxToken+1 {
				return fail("%s: token %d, want %d after an intervening lock on docs", tc.name, n, auxToken+1)
			}
			token = value
			res.Header.Set("Lock-Token", "<lock-token>")
		}
		if token != "" {
			body = bytes.ReplaceAll(body, []byte("<D:href>"+token+"</D:href>"), []byte("<D:href>lock-token</D:href>"))
		}
		if res.Header.Get("Date") != "" {
			res.Header.Set("Date", "<date>")
		}
		if tc.wallClock {
			response, err := driveResponse(res, body, true)
			if err != nil {
				return err
			}
			fmt.Fprintf(lines, "%s: %s\n", tc.name, response)
			continue
		}
		headers, err := json.Marshal(res.Header)
		if err != nil {
			return err
		}
		fmt.Fprintf(lines, "%s: %s %s %q\n", tc.name, res.Status, headers, body)
	}
	return nil
}
