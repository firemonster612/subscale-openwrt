// Compare the streamed DAV parser's selected mode and qualified property names with the fork.

package oracle

import (
	"encoding/hex"
	"encoding/xml"
	"math/rand"
	"strings"

	"github.com/tailscale/xnet/webdav"
)

func init() {
	registerOp(oracleOp{
		name:        "webdav_propfind",
		requestKeys: []fieldName{fieldHex},
		generate:    generatePropfind,
		reference:   propertyReference(webdav.SubscalePropfind),
	})
	registerOp(oracleOp{
		name:        "webdav_proppatch",
		requestKeys: []fieldName{fieldHex},
		generate:    generateProppatch,
		reference:   propertyReference(webdav.SubscaleProppatch),
	})
}

func propertyReference(parse func([]byte) (byte, []xml.Name)) func(fields) fields {
	return func(f fields) fields {
		mode, names := parse(unhex(f.get(fieldHex)))
		out := []byte{mode}
		for _, name := range names {
			out = appendText(appendText(out, name.Space), name.Local)
		}
		return encoded(out)
	}
}

func generatePropfind(r *rand.Rand) fields {
	if oneIn(r, 20) {
		return encoded(nil)
	}
	var doc strings.Builder
	doc.WriteString(pick(r, "", "<?xml version='1.0'?>", "<!--start-->"))
	doc.WriteString(pick(r, "<propfind xmlns='DAV:'", "<propfind", "<propfind xmlns='urn:wrong'"))
	doc.WriteString(" xmlns:d='DAV:' xmlns:e='urn:a&amp;b'>")
	for n := 1 + r.Intn(3); n > 0; n-- {
		switch r.Intn(7) {
		case 0:
			doc.WriteString("<d:allprop/>")
		case 1:
			doc.WriteString("<d:propname/>")
		case 2:
			doc.WriteString("<e:unknown><d:propname/></e:unknown>")
		default:
			group := pick(r, "d:prop", "d:prop", "d:include", "prop")
			doc.WriteString("<" + group + ">")
			for count := r.Intn(9); count > 0; count-- {
				name := pick(r, "d:getetag", "e:cost", "getlastmodified", "e:été", "plain")
				doc.WriteString(pick(r, "", " ignored ", "<!-- note -->"))
				doc.WriteString("<" + name + pick(r, "", " hint='n'"))
				content := pick(r, "", "", "<!-- comment -->", "<?pi data?>", " ", "<d:x/>", "x&amp;y")
				if content == "" {
					doc.WriteString("/>")
				} else {
					doc.WriteString(">" + content + "</" + name + ">")
				}
			}
			doc.WriteString("</" + group + ">")
		}
	}
	if !oneIn(r, 12) {
		doc.WriteString("</propfind>")
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString([]byte(doc.String()))}}
}

func generateProppatch(r *rand.Rand) fields {
	var doc strings.Builder
	doc.WriteString(pick(r, "", "<?xml version='1.0'?>", "<!--start-->"))
	doc.WriteString(pick(r, "<propertyupdate xmlns='DAV:'", "<propertyupdate xmlns='urn:wrong'"))
	doc.WriteString(" xmlns:d='DAV:' xmlns:e='urn:a&amp;b'>")
	for n := r.Intn(4); n > 0; n-- {
		op := pick(r, "d:set", "d:set", "d:remove", "d:invalid")
		doc.WriteString("<" + op + "><d:prop>")
		for count := r.Intn(6); count > 0; count-- {
			name := pick(r, "d:getetag", "e:cost", "e:été", "plain")
			content := pick(r, "", "", "<!--comment-->", "x&amp;y", "<e:child/>", "<![CDATA[<>]]>")
			doc.WriteString("<" + name + pick(r, "", " xml:lang='en'"))
			if content == "" && oneIn(r, 2) {
				doc.WriteString("/>")
			} else {
				doc.WriteString(">" + content + "</" + name + ">")
			}
		}
		doc.WriteString("</d:prop></" + op + ">")
	}
	if !oneIn(r, 12) {
		doc.WriteString("</propertyupdate>")
	}
	return encoded([]byte(doc.String()))
}
