// Package oracle checks the CLI's name, path and Serve config parsing against Tailscale.
package oracle

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/go-json-experiment/json/jsontext"
	"golang.org/x/sys/unix"
	"tailscale.com/ipn"
	"tailscale.com/ipn/conffile"
	"tailscale.com/tailcfg"
	"tailscale.com/types/ipproto"
	"tailscale.com/util/dnsname"
)

const (
	fieldService fieldName = "service"
	fieldTarget  fieldName = "target"
)

func init() {
	registerOp(oracleOp{
		name:        "dns_hostname",
		requestKeys: []fieldName{fieldHex},
		generate:    func(r *rand.Rand) fields { return encoded(generateName(r, "")) },
		reference:   textOp(func(s string) []byte { return errorText(dnsname.ValidHostname(s)) }),
	})
	registerOp(oracleOp{
		name:        "service_name",
		requestKeys: []fieldName{fieldHex},
		generate:    func(r *rand.Rand) fields { return encoded(generateName(r, "svc:")) },
		reference: textOp(func(s string) []byte {
			return errorText(tailcfg.ServiceName(s).Validate())
		}),
	})
	registerOp(oracleOp{
		name:        "path_clean",
		requestKeys: []fieldName{fieldHex},
		generate:    generatePath,
		reference:   textOp(func(s string) []byte { return []byte(filepath.Clean(s)) }),
	})
	registerOp(oracleOp{
		name:        "services_file",
		requestKeys: []fieldName{fieldHex, fieldService},
		generate:    generateServicesFile,
		reference:   referenceServicesFile,
	})
	registerOp(oracleOp{
		name:        "serve_target",
		requestKeys: []fieldName{fieldHex, fieldKind},
		generate:    generateServeTarget,
		reference:   referenceServeTarget,
	})
	registerOp(oracleOp{
		name:        "proto_port_range",
		requestKeys: []fieldName{fieldHex, fieldTarget},
		generate:    generateProtoPortRange,
		reference:   referenceProtoPortRange,
	})
	registerOp(oracleOp{
		name:        "check_tag",
		requestKeys: []fieldName{fieldHex},
		generate:    generateTag,
		reference: textOp(func(s string) []byte {
			return errorText(tailcfg.CheckTag(s))
		}),
	})
}

// textOp applies f to the request's text; the C side takes no NUL bytes.
func textOp(f func(string) []byte) func(fields) fields {
	return func(req fields) fields {
		data := unhex(req.get(fieldHex))
		if bytes.IndexByte(data, 0) >= 0 || len(data) > 1024 {
			return fail("invalid")
		}
		return encoded(f(string(data)))
	}
}

func errorText(err error) []byte {
	if err == nil {
		return []byte{}
	}
	// jsonv2 words each error "cannot" or "unable to", picked at random per process; the C
	// side always says "cannot".
	return []byte(strings.ReplaceAll(err.Error(), "json: unable to ", "json: cannot "))
}

// generateName builds names from labels of mostly DNS characters, with dots, edge lengths,
// and now and then a byte DNS names refuse; prefix starts most of them.
func generateName(r *rand.Rand, prefix string) []byte {
	const dns = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-"
	odd := []byte{' ', '\t', '\n', 0x01, 0x7f, '_', '\'', '"', '\\', '/', ':', 0x80, 0xa0, 0xc3, 0xa9, 0xff}
	var name []byte
	if prefix != "" && r.Intn(8) != 0 {
		name = append(name, prefix...)
	}
	if oneIn(r, 10) {
		name = append(name, '.')
	}
	for labels := r.Intn(5); labels >= 0; labels-- {
		size := r.Intn(12)
		switch r.Intn(10) {
		case 0:
			size = 62 + r.Intn(4)
		case 1:
			size = 0
		}
		for i := 0; i < size; i++ {
			if oneIn(r, 25) {
				name = append(name, odd[r.Intn(len(odd))])
			} else {
				name = append(name, dns[r.Intn(len(dns))])
			}
		}
		if labels > 0 || oneIn(r, 4) {
			name = append(name, '.')
		}
	}
	if oneIn(r, 30) {
		for len(name) < 250+r.Intn(10) {
			name = append(name, 'a', '.')
		}
	}
	return name
}

// generatePath joins elements, dots and slashes in any order.
func generatePath(r *rand.Rand) fields {
	parts := []string{"/", "//", ".", "..", "a", "bc", "...", "d.e", " ", "x/", "/y"}
	var path []byte
	for n := r.Intn(12); n > 0; n-- {
		path = append(path, parts[r.Intn(len(parts))]...)
	}
	return encoded(path)
}

func generateServicesFile(r *rand.Rand) fields {
	var text, service string
	switch r.Intn(24) {
	case 0:
		text = `{"Services":{"svc:old":{}}}`
	case 1:
		text = `{"services":{}}`
	case 2:
		text = `{"version":"2.0.0"}`
	case 3:
		text = `{"version":1}`
	case 4:
		text = `{"version":"0.0.1","services":{"svc:db":{"version":"0.0.1","endpoints":{}}}}`
	case 5:
		text = `{"version":"0.0.1","services":{"svc:db":{"advertised":true}}}`
	case 6:
		text = `{"version":"0.0.1","services":{"svc:db":{"endpoints":{"tcp:80-81":"tcp://localhost:8080"}}}}`
	case 7:
		text = `{"version":"0.0.1","services":{"svc:db":{"endpoints":{"tcp:80":"TUN"}}}}`
	case 8:
		text = `{"version":"0.0.1","services":{"svc:db":{"endpoints":{"tcp:0":"tcp://localhost:8080"}}}}`
	case 9:
		text = `{"version":"0.0.1","services":{}}`
	case 10:
		text = `{"version":"0.0.1","services":{"svc:site":{"endpoints":{"80":"ftp://localhost:21"}}}}`
	default:
		advertised := []string{"true", "false", "null"}
		port := 1 + r.Intn(65535)
		details := fmt.Sprintf(`"endpoints":{"tcp:%d":"https://EXAMPLE.COM:443","tcp:%d":"https://unix:/run/web.sock"}`,
			port, port%65535+1)
		if !oneIn(r, 4) {
			details += `,"advertised":` + advertised[r.Intn(len(advertised))]
		}
		if oneIn(r, 3) {
			service = fmt.Sprintf("svc:site-%d", r.Intn(1000))
			text = `{"version":"0.0.1",` + details + `}`
		} else {
			text = `{"version":"0.0.1","services":{"svc:web":{` + details + `},"svc:tun":{"endpoints":{"*":"TUN"}}}}`
		}
	}
	if oneIn(r, 3) {
		// Every text is a non-empty object, so the trailing comma is valid HuJSON.
		text = "// services\n{/* example */" + text[1:len(text)-1] + ",}"
	}
	f := encoded([]byte(text))
	f.set(fieldService, hex.EncodeToString([]byte(service)))
	return f
}

// LoadServicesConfig takes a filename and calls loadConfigV0 only after inspecting the version.
func referenceServicesFile(f fields) fields {
	fd, err := unix.MemfdCreate("services-config", unix.MFD_CLOEXEC)
	if err != nil {
		return fail(err.Error())
	}
	file := os.NewFile(uintptr(fd), "services-config")
	defer file.Close()
	if _, err := file.Write(unhex(f.get(fieldHex))); err != nil {
		return fail(err.Error())
	}
	config, err := conffile.LoadServicesConfig(fmt.Sprintf("/proc/self/fd/%d", fd), string(unhex(f.get(fieldService))))
	if err != nil {
		return encoded(errorText(err))
	}
	rows := make([][]any, 0)
	if config.Legacy != nil {
		// The C loader keeps legacy handlers as raw JSON and lists the advertised services.
		for _, name := range slices.Sorted(maps.Keys(config.Legacy.Services)) {
			rows = append(rows, []any{name, true, [][]string{}})
		}
	} else {
		for _, name := range slices.Sorted(maps.Keys(config.Services)) {
			svc := config.Services[name]
			sources := slices.Collect(maps.Keys(svc.Endpoints))
			slices.SortFunc(sources, func(a, b *tailcfg.ProtoPortRange) int { return cmp.Compare(a.Ports.First, b.Ports.First) })
			endpoints := make([][]string, 0, len(sources))
			for _, source := range sources {
				endpoints = append(endpoints, endpointFields(*source, *svc.Endpoints[source]))
			}
			rows = append(rows, []any{name, svc.Advertised != "false", endpoints})
		}
	}
	return cliJSON([]any{config.Legacy != nil, rows})
}

func generateServeTarget(r *rand.Rand) fields {
	kind := byte(r.Intn(4)) // HTTP, HTTPS, TCP, TLS-terminated TCP
	// The last scheme is valid but longer than any supported one. url.Parse lowercases a
	// scheme, so mixed-case ones are supported too.
	schemes := []string{"", "http://", "https://", "https+insecure://", "tcp://", "udp://",
		"HTTP://", "Https://", "hTTps+InSecure://", "TCP://", "abcdefghijklmnopqrstuvwxyzabcdefgh://"}
	// Userinfo url.URL keeps, escapes again on the way out or refuses.
	users := []string{"", "", "", "user@", "u:p@", "a%40b:c%3ad%2B@", "x!$&'()*+,;=~@", ":@", "u:p:q@",
		"a@b@", "a%2@", "u:%zz@", "%4:x@", "bad user@", "café@", strings.Repeat("u", 300) + "@"}
	// Hosts url.parseHost refuses (a '[' inside, a byte hosts may not hold, an escape of an
	// ASCII byte or a malformed one, junk after ']', a second colon, brackets around what
	// netip.ParseAddr refuses or around IPv4) and ones it keeps that %q writes escaped.
	hosts := []string{"localhost", "127.0.0.1", "[::1]", "[2001:db8::1]", "example.com", "bad_host",
		"[::1", "[2001:db8::1", "a[b", "bad\\host", "x{y}", "bad host", "h%41st", "h%2", "h%zz",
		"[::1]x", "example.com:80", "b\"ad", "bad\xffhost", "caf\u00e9",
		"[example.com]", "[1.2.3.4]", "[::ffff:1.2.3.4]", "[fe80::1%25eth0]", "[%25eth0]", "[]",
		"[1:2:3:4:5:6:7:8:9]", "[1::2::3]", "[12345::]", "[::1.2.3]", "[::1.2.3.256]",
		"[::01.2.3.4]", "[1:2:3:4:5:6:7:1.2.3.4]", "[:1]", "[1:]", "[::g]", "[1.2.3.4%25z]",
		"[::1%25]", "[1:2:3:4:5:6:7::]", "[::1:2:3:4:5:6:7:8]", "[fe80::1%25eth%30]",
		// Longer than a hostname may be, without and within brackets.
		strings.Repeat("a", 300), "[" + strings.Repeat("1", 300) + "]"}
	host := hosts[r.Intn(len(hosts))]
	if oneIn(r, 4) {
		host = "[fe80::1%25" + generateZone(r) + "]"
	}
	ports := []string{"", ":", ":0", ":00080", ":65536", ":abc", ":8x",
		fmt.Sprintf(":%d", 1+r.Intn(65535))}
	// The C parser ends the authority at '#', which url.ParseRequestURI does not, so '#'
	// appears only in paths.
	paths := []string{"", "/", "/a/b%20c", "/hello?q=a&x=2", "/a b", "/caf\u00e9/x y?q=a b",
		"/a%2Fb c", "/(x)!*'[y]", "/(x)!*'[y] z", "/a#b", "/a%zz", "/a%2", "/%41%7e%7E?%zz",
		"/q\"x", "/\xff"}
	var text string
	switch r.Intn(8) {
	case 0:
		text = ""
	case 1:
		text = "unix:"
	case 2:
		text = "unix:/run/site.sock"
	case 3:
		text = fmt.Sprintf("%05d", r.Intn(65537))
	default:
		text = schemes[r.Intn(len(schemes))] + users[r.Intn(len(users))] + host +
			ports[r.Intn(len(ports))] + paths[r.Intn(len(paths))]
	}
	f := encoded([]byte(text))
	f.set(fieldKind, hex.EncodeToString([]byte{kind}))
	return f
}

// generateZone builds an IPv6 zone after its "%25" from pieces url.parseHost's zone rule
// keeps or refuses: bytes written as they are, escapes of a host byte, a space, '%', an
// ASCII byte a host may not hold or a non-ASCII byte, and malformed escapes.
func generateZone(r *rand.Rand) string {
	pieces := []string{"eth", "0", "-", "~", "!", "%30", "%41", "%7e", "%2D", "%20", "%25",
		"%2F", "%0a", "%40", "%c3%a9", "%ff", "%2", "%zz", "%", " ", "/", "\xff"}
	var zone strings.Builder
	for n := r.Intn(5); n >= 0; n-- {
		zone.WriteString(pieces[r.Intn(len(pieces))])
	}
	return zone.String()
}

func referenceServeTarget(f fields) fields {
	kind := unhex(f.get(fieldKind))
	if len(kind) != 1 || kind[0] > 3 {
		return fail("invalid")
	}
	return textOp(func(text string) []byte {
		schemes, defaultScheme := []string{"http", "https", "https+insecure", "unix"}, "http"
		if kind[0] >= 2 {
			schemes, defaultScheme = []string{"tcp", "unix"}, "tcp"
		}
		target, err := ipn.ExpandProxyTargetValue(text, schemes, defaultScheme)
		if err != nil {
			return errorText(err)
		}
		return []byte(target)
	})(f)
}

func generateProtoPortRange(r *rand.Rand) fields {
	port := 1 + r.Intn(65535)
	ports := []string{"*", "", "0", "65536", "80-0", "9-8", "1-2-3", strconv.Itoa(port), fmt.Sprintf("%05d-%d", port, port+1)}
	prefixes := []string{"", ":", "*:", "0:", "tcp:", "TCP:", "6:", "udp:", "255:", "256:", "unknown:", "tcp,udp:"}
	schemes := []string{"http", "https", "https+insecure", "tcp", "tls-terminated-tcp"}
	hosts := []string{"LOCALHOST", "127.0.0.1", "[2001:db8::1]", "DB.Example.COM", "bad,host", ""}
	source := prefixes[r.Intn(len(prefixes))] + ports[r.Intn(len(ports))]
	scheme := schemes[r.Intn(len(schemes))]
	var target string
	switch r.Intn(8) {
	case 0:
		target = "TUN"
	case 1:
		files := []string{"/srv/www", "/srv//site/../www", "", "srv/./a/", "/../x", "./", "a/../.."}
		target = "file://" + files[r.Intn(len(files))]
	case 2:
		target = "udp://localhost:53"
	case 3:
		target = "localhost"
	case 4:
		target = scheme + "://unix:"
	case 5:
		target = scheme + "://unix:/run/site.sock"
	default:
		target = scheme + "://" + hosts[r.Intn(len(hosts))] + ":" + ports[r.Intn(len(ports))]
	}
	f := encoded([]byte(source))
	f.set(fieldTarget, hex.EncodeToString([]byte(target)))
	return f
}

func referenceProtoPortRange(f fields) fields {
	var source tailcfg.ProtoPortRange
	if err := source.UnmarshalText(unhex(f.get(fieldHex))); err != nil {
		return encoded(errorText(err))
	}
	var target conffile.Target
	text, err := json.Marshal(string(unhex(f.get(fieldTarget))))
	if err != nil {
		return fail(err.Error())
	}
	if err := target.UnmarshalJSONFrom(jsontext.NewDecoder(bytes.NewReader(text))); err != nil {
		return encoded(errorText(err))
	}
	return cliJSON(endpointFields(source, target))
}

func endpointFields(source tailcfg.ProtoPortRange, target conffile.Target) []string {
	proto := "other"
	switch source.Proto {
	case 0:
		proto = "any"
	case int(ipproto.TCP):
		proto = "tcp"
	}
	row := []string{proto + ":" + source.Ports.String(), string(target.Protocol), target.Destination}
	if target.Protocol != conffile.ProtoTUN {
		row = append(row, target.DestinationPorts.String())
	}
	return row
}

func cliJSON(value any) fields {
	data, err := json.Marshal(value)
	if err != nil {
		return fail(err.Error())
	}
	return encoded(data)
}

func generateTag(r *rand.Rand) fields {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const valid = letters + "0123456789-"
	invalid := []rune("._/ :!é")
	prefix := "tag:"
	if oneIn(r, 10) {
		prefix = "Tag:"
	}
	var tag strings.Builder
	tag.WriteString(prefix)
	if !oneIn(r, 10) {
		tag.WriteByte(letters[r.Intn(len(letters))])
		couldPass := prefix == "tag:"
		if oneIn(r, 5) {
			tag.WriteRune(invalid[r.Intn(len(invalid))])
			couldPass = false
		}
		// CheckTag has no length limit, but a valid tag over 251 bytes does not fit the C
		// side's 256-byte AdvertiseTags pref (IPN_TAGS_JSON) and fails there.
		limit := 1024
		if couldPass {
			limit = 252
		}
		for n := r.Intn(limit - tag.Len()); n > 0; n-- {
			tag.WriteByte(valid[r.Intn(len(valid))])
		}
	} else if oneIn(r, 2) {
		tag.WriteString("0db")
	}
	return encoded([]byte(tag.String()))
}
