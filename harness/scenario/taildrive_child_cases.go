// The request sequence replayed against the two Taildrive children.

package scenario

import (
	"net/http"
	"strings"
)

const driveDocs = "/{token}/docs"
const driveHello = driveDocs + "/hello.txt"

// 784111777000000123 in hexadecimal, followed by the file's 12-byte size.
const driveHelloETag = `"ae1b981bc490a7bc"`

func driveHeader(key, value string) http.Header {
	return http.Header{key: {value}}
}

func driveReadCases() []driveCase {
	return []driveCase{
		{name: "wrong-token", method: "GET", path: "/wrong/docs", code: 403},
		{name: "missing-share", method: "GET", path: "/{token}", code: 400},
		{name: "unknown-share", method: "GET", path: "/{token}/unknown", code: 404},
		{name: "clean-before-auth", method: "GET", path: driveDocs + "/%2e%2e/%2e%2e/docs", code: 403},
		{name: "second-share", method: "OPTIONS", path: "/{token}/aux", code: 200},
		{name: "options-star", method: "OPTIONS", path: "*", code: 200},
		{name: "options-collection", method: "OPTIONS", path: driveDocs, code: 200},
		{name: "options-file", method: "OPTIONS", path: driveHello, code: 200},
		{name: "options-missing", method: "OPTIONS", path: driveDocs + "/absent", code: 200},
		{name: "file", method: "GET", path: driveHello, code: 200},
		{name: "file-head", method: "HEAD", path: driveHello, code: 200},
		{name: "post", method: "POST", path: driveHello, code: 200, body: "ignored"},
		{name: "escaped-file", method: "GET", path: driveDocs + "//%68ello.txt?ignored=1", code: 200},
		{name: "get-directory", method: "GET", path: driveDocs, code: 405},
		{name: "head-missing", method: "HEAD", path: driveDocs + "/absent", code: 404},
		{name: "unknown-method", method: "FOO", path: driveHello, code: 400},
		{name: "range", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=0-4"), code: 206},
		{name: "multi-range", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=0-4,6-10"), code: 206},
		{name: "range-total-larger-than-file", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=4-11,4-11"), code: 200},
		{name: "range-many", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=4-4"+strings.Repeat(",4-4", 16)), code: 200},
		{name: "range-no-overlap", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=999-"), code: 416},
		{name: "range-invalid", method: "GET", path: driveHello, header: driveHeader("Range", "bytes=bad"), code: 416},
		{name: "modified-since", method: "GET", path: driveHello, header: driveHeader("If-Modified-Since", driveFixedDate), code: 304},
		{name: "match-etag", method: "GET", path: driveHello, header: driveHeader("If-Match", driveHelloETag), code: 200},
		{name: "failed-match", method: "GET", path: driveHello, header: driveHeader("If-Match", `"wrong"`), code: 412},
		{name: "none-match", method: "HEAD", path: driveHello, header: driveHeader("If-None-Match", `W/`+driveHelloETag), code: 304},
		{name: "range-etag", method: "GET", path: driveHello,
			header: http.Header{"Range": {"bytes=0-4"}, "If-Range": {driveHelloETag}}, code: 206},
	}
}

func driveWriteCases() []driveCase {
	return []driveCase{
		{name: "put", method: "PUT", path: driveDocs + "/new", body: "new", code: 201, wallClock: true},
		{name: "put-chunked", method: "PUT", path: driveDocs + "/new", body: "replaced", code: 201, chunked: true, wallClock: true},
		{name: "put-missing-parent", method: "PUT", path: driveDocs + "/absent/file", body: "x", code: 404},
		{name: "put-directory", method: "PUT", path: driveDocs + "/tree", body: "x", code: 404},
		{name: "put-if-invalid", method: "PUT", path: driveDocs + "/new", header: driveHeader("If", "()"), code: 400},
		{name: "put-if-tag-host", method: "PUT", path: driveDocs + "/new",
			header: driveHeader("If", "<http://{addr}/new> (<token>)"), code: 412},
		{name: "mkcol", method: "MKCOL", path: driveDocs + "/collection", code: 201},
		{name: "mkcol-exists", method: "MKCOL", path: driveDocs + "/collection", code: 405},
		{name: "mkcol-missing-parent", method: "MKCOL", path: driveDocs + "/absent/collection", code: 409},
		{name: "mkcol-body", method: "MKCOL", path: driveDocs + "/with-body", body: "x", code: 415},
		{name: "copy", method: "COPY", path: driveHello, header: driveHeader("Destination", "/copied%20file?ignored=1#fragment"), code: 201},
		{name: "copy-result", method: "GET", path: driveDocs + "/copied%20file", code: 200, wallClock: true},
		{name: "copy-no-overwrite", method: "COPY", path: driveHello,
			header: http.Header{"Destination": {"/copied%20file"}, "Overwrite": {"F"}}, code: 412},
		{name: "copy-absolute", method: "COPY", path: driveHello, header: driveHeader("Destination", "http://{addr}/target"), code: 502},
		{name: "copy-empty-path", method: "COPY", path: driveHello, header: driveHeader("Destination", "?empty"), code: 502},
		{name: "copy-bad-url", method: "COPY", path: driveHello, header: driveHeader("Destination", "/%xyz"), code: 400},
		{name: "copy-same", method: "COPY", path: driveHello, header: driveHeader("Destination", "/hello.txt"), code: 403},
		{name: "copy-missing", method: "COPY", path: driveDocs + "/absent", header: driveHeader("Destination", "/new"), code: 404},
		{name: "copy-depth-1", method: "COPY", path: driveDocs + "/tree",
			header: http.Header{"Destination": {"/shallow"}, "Depth": {"1"}}, code: 400},
		{name: "copy-shallow", method: "COPY", path: driveDocs + "/tree",
			header: http.Header{"Destination": {"/shallow"}, "Depth": {"0"}}, code: 201},
		{name: "shallow-child-missing", method: "GET", path: driveDocs + "/shallow/nested/999", code: 404},
		{name: "copy-recursive", method: "COPY", path: driveDocs + "/tree", header: driveHeader("Destination", "/deep"), code: 201},
		{name: "recursive-child", method: "GET", path: driveDocs + "/deep/nested/999", code: 200, wallClock: true},
		{name: "move-missing-destination", method: "MOVE", path: driveDocs + "/new", code: 400},
		{name: "move-depth-0", method: "MOVE", path: driveDocs + "/new",
			header: http.Header{"Destination": {"/moved"}, "Depth": {"0"}}, code: 400},
		{name: "move", method: "MOVE", path: driveDocs + "/new", header: driveHeader("Destination", "/moved"), code: 201},
		{name: "move-missing", method: "MOVE", path: driveDocs + "/absent", header: driveHeader("Destination", "/gone"), code: 403},
		{name: "move-no-overwrite", method: "MOVE", path: driveDocs + "/moved",
			header: driveHeader("Destination", "/copied%20file"), code: 412},
		{name: "move-overwrite", method: "MOVE", path: driveDocs + "/moved",
			header: http.Header{"Destination": {"/copied%20file"}, "Overwrite": {"T"}}, code: 204},
		{name: "moved-content", method: "GET", path: driveDocs + "/copied%20file", code: 200, wallClock: true},
		{name: "delete-missing", method: "DELETE", path: driveDocs + "/moved", code: 404},
		{name: "delete-file", method: "DELETE", path: driveDocs + "/copied%20file", code: 204},
		{name: "delete-root", method: "DELETE", path: driveDocs, code: 405},
		{name: "delete-recursive", method: "DELETE", path: driveDocs + "/deep", code: 204},
		{name: "deleted-child", method: "GET", path: driveDocs + "/deep/nested/999", code: 404},
	}
}
