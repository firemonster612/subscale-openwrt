// Compare lockinfo status and verbatim owner XML with the WebDAV fork.

package oracle

import (
	"math/rand"
	"strings"

	"github.com/tailscale/xnet/webdav"
)

func init() {
	registerOp(oracleOp{
		name:        "webdav_lockinfo",
		requestKeys: []fieldName{fieldHex},
		generate:    generateLockInfo,
		reference:   lockInfoReference,
	})
}

func lockInfoReference(f fields) fields {
	status, owner := webdav.SubscaleLockInfo(unhex(f.get(fieldHex)))
	return encoded(append([]byte{byte(status >> 8), byte(status)}, owner...))
}

func generateLockInfo(r *rand.Rand) fields {
	if oneIn(r, 12) {
		return encoded(nil)
	}
	var doc strings.Builder
	doc.WriteString(pick(r, "", "<?xml version='1.0'?>", "<!--start-->"))
	root := pick(r, "lockinfo", "d:lockinfo", "wrong")
	doc.WriteString("<" + root + " xmlns='DAV:' xmlns:d='DAV:' xmlns:o='urn:owner'>")
	doc.WriteString(pick(r, "", "<d:lockscope><d:exclusive/></d:lockscope>",
		"<lockscope><shared/></lockscope>", "<lockscope><exclusive/><shared/></lockscope>"))
	doc.WriteString(pick(r, "", "<d:locktype><d:write/></d:locktype>", "<locktype><read/></locktype>"))
	for n := r.Intn(3); n > 0; n-- {
		doc.WriteString(pick(r, "<owner/>", "<d:owner></d:owner>",
			"<o:owner>Ja&#110;e\r\n &amp; <o:name x = '1'/><!-- note --><?pi data?><![CDATA[<&>]]></o:owner>",
			"<owner><href>https://example.org/user</href><d:x xmlns:d = \"urn:example\"/></owner>"))
	}
	if !oneIn(r, 10) {
		doc.WriteString("</" + root + ">")
	}
	return encoded([]byte(doc.String()))
}
