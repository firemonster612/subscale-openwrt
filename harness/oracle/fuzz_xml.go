// The XML scanner oracle: src/proto/xml.c's xml_scan against Go's encoding/xml, the decoder
// goupnp reads every IGD description and SOAP reply with.

package oracle

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"io"
	"math/rand"
	"regexp"
	"strings"
	"unicode/utf8"
)

func init() {
	registerOp(oracleOp{
		name:        "xml_scan",
		requestKeys: []fieldName{fieldHex},
		generate:    generateXML,
		reference:   referenceXML,
	})
}

// xmlEvents is the element stream of a well-formed document as encoding/xml's strict decoder
// tokenizes it: for each start tag, its depth and local name; for each end tag, the text of
// an element without child elements, else nothing. ok is false when Go's decoder rejects
// the document, and also, as XML 1.0 requires and Go's decoder does not check, when it has a
// DOCTYPE, character data outside the root, not exactly one root, or an XML declaration that
// is not first or not XMLDecl's grammar (version 1.0 first; xml_scan also takes only UTF-8,
// as Go does without a CharsetReader). goupnp's Decode stops at the end of the root and
// never sees what follows, so it accepts more; xml_scan fails closed.
func xmlEvents(doc []byte) (events []byte, ok bool) {
	type open struct {
		text  []byte
		child bool
	}
	var stack []open
	roots := 0
	d := xml.NewDecoder(bytes.NewReader(doc))
	for {
		offset := d.InputOffset()
		tok, err := d.Token()
		if err == io.EOF {
			return events, roots == 1
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			// XML 1.0 separates attributes by whitespace, and Namespaces in XML makes every
			// name a QName; Go's decoder checks neither.
			if !xmlStartTag.Match(doc[offset:d.InputOffset()]) {
				return nil, false
			}
			if len(stack) == 0 {
				roots++
			} else {
				stack[len(stack)-1].child = true
			}
			stack = append(stack, open{})
			events = appendText(append(events, 'S', byte(len(stack))), t.Name.Local)
		case xml.EndElement:
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			events = append(events, 'E')
			if !top.child {
				events = appendText(events, string(top.text))
			}
		case xml.CharData:
			if offset == 0 { // Go reads a byte order mark as text; XML allows one first.
				t = bytes.TrimPrefix(t, []byte("\xef\xbb\xbf"))
			}
			if len(stack) == 0 {
				if len(bytes.Trim(t, " \t\r\n")) > 0 {
					return nil, false
				}
				continue
			}
			stack[len(stack)-1].text = append(stack[len(stack)-1].text, t...)
		case xml.Directive:
			return nil, false
		case xml.Comment:
			if !xmlChars(t) {
				return nil, false
			}
		case xml.ProcInst:
			// XML 1.0 separates a target from its data by whitespace, and Namespaces in XML
			// makes the target a name; Go's decoder checks neither, nor the data's characters.
			after := doc[int(offset)+2+len(t.Target):]
			separated := bytes.HasPrefix(after, []byte("?>")) || strings.ContainsRune(" \t\r\n", rune(after[0]))
			if !separated || !xmlTarget.MatchString(t.Target) || !xmlChars(t.Inst) {
				return nil, false
			}
			first := offset == 0 || (offset == 3 && bytes.HasPrefix(doc, []byte("\xef\xbb\xbf")))
			if strings.EqualFold(t.Target, "xml") && (t.Target != "xml" || !first || !xmlDecl.Match(t.Inst)) {
				return nil, false
			}
		}
	}
}

// xmlStartTag is a start tag whose names are QNames, in the ASCII xml_scan takes (real
// IGDs name everything in ASCII), and whose attributes each follow whitespace.
var xmlStartTag = regexp.MustCompile(`^<` + xmlQName + `(\s+` + xmlQName + `\s*=\s*("[^"]*"|'[^']*'))*\s*/?>$`)

var xmlTarget = regexp.MustCompile(`^` + xmlQName + `$`)

// xmlChars reports whether b is UTF-8 made of XML 1.0 characters, which comments and
// processing instructions must be and Go's decoder checks only in text.
func xmlChars(b []byte) bool {
	for _, r := range string(b) {
		if r == utf8.RuneError || (r < 0x20 && !strings.ContainsRune("\t\n\r", r)) ||
			(r >= 0xd800 && r <= 0xdfff) || r == 0xfffe || r == 0xffff {
			return false
		}
	}
	return utf8.Valid(b)
}

const xmlQName = `[A-Za-z_][-A-Za-z0-9_.]*(:[A-Za-z_][-A-Za-z0-9_.]*)?`

// xmlDecl is the body of an XML declaration that xml_scan takes.
var xmlDecl = regexp.MustCompile(`^[ \t\r\n]*version[ \t\r\n]*=[ \t\r\n]*("1\.0"|'1\.0')` +
	`([ \t\r\n]+encoding[ \t\r\n]*=[ \t\r\n]*("(?i:utf-8)"|'(?i:utf-8)'))?` +
	`([ \t\r\n]+standalone[ \t\r\n]*=[ \t\r\n]*("yes"|"no"|'yes'|'no'))?[ \t\r\n]*$`)

// xmlWellFormed reports whether doc is well-formed as xmlEvents defines it: the comparisons
// of the UPnP ops let ours reject only a document that is not.
func xmlWellFormed(doc []byte) bool {
	_, ok := xmlEvents(doc)
	return ok
}

// 0 for a rejected document, else 1 and its events.
func referenceXML(f fields) fields {
	events, ok := xmlEvents(unhex(f.get(fieldHex)))
	if !ok {
		return encoded([]byte{0})
	}
	return encoded(append([]byte{1}, events...))
}

// xmlName is an element or attribute name, sometimes prefixed.
func xmlName(r *rand.Rand) string {
	name := pick(r, "a", "root", "device", "Body", "Name_1", "x-y", "z.9", "_u", "NewExternalIPAddress")
	if oneIn(r, 4) {
		name = pick(r, "s", "u", "dev") + ":" + name
	}
	return name
}

// xmlText is character data: plain, entity and character references, CDATA, comments
// and processing instructions, and multi-byte UTF-8.
func xmlText(r *rand.Rand) string {
	var b strings.Builder
	for n := r.Intn(4); n > 0; n-- {
		b.WriteString(pick(r, "text", " ", "\n\t", "a &amp; b", "&lt;&gt;&quot;&apos;", "&#65;&#x42;", "&#x1F600;",
			"<![CDATA[<raw> & ]]>", "<!-- note -->", "<?pi data?>", "été", "]]", "1.2.3.4"))
	}
	return b.String()
}

// xmlElement is an element with up to three distinct attributes and either text or children.
func xmlElement(r *rand.Rand, depth int) string {
	name := xmlName(r)
	var b strings.Builder
	b.WriteString("<" + name)
	for i, n := 0, r.Intn(4); i < n; i++ {
		quote := pick(r, `"`, `'`)
		b.WriteString(pick(r, " ", "\n ", "\t") + []string{"id", "xmlns:s", "u:attr"}[i] + pick(r, "=", " = ") +
			quote + pick(r, "v", "", "a &amp; b", "&#60;", "urn:x") + quote)
	}
	if oneIn(r, 5) {
		b.WriteString(pick(r, "/>", " />"))
		return b.String()
	}
	b.WriteString(">")
	if depth < 5 && !oneIn(r, 3) {
		for n := 1 + r.Intn(3); n > 0; n-- {
			b.WriteString(pick(r, "", "\n  ") + xmlElement(r, depth+1))
		}
		if oneIn(r, 4) {
			b.WriteString(xmlText(r))
		}
	} else {
		b.WriteString(xmlText(r))
	}
	b.WriteString("</" + name + pick(r, ">", " >"))
	return b.String()
}

func generateXML(r *rand.Rand) fields {
	doc := pick(r, "", `<?xml version="1.0"?>`, `<?xml version='1.0' encoding='UTF-8' standalone='yes'?>`,
		"\xef\xbb\xbf", "<!-- head -->") + pick(r, "", "\n") + xmlElement(r, 1) + pick(r, "", "\n", "<!-- tail -->", "<?pi?>")
	b := []byte(doc)
	if oneIn(r, 2) {
		b = mutateMarkup(r, b)
	}
	return fields{values: fieldValues{fieldHex: hex.EncodeToString(b)}}
}
