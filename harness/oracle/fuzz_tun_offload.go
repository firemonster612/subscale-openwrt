// Differential TUN offload: frames the kernel hands a virtio-net TUN, split by
// wireguard-go's handleVirtioRead, and packet batches coalesced by its handleGRO.

package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/rand"
	"unsafe" // Test-only access to unexported pinned reference functions.

	"github.com/tailscale/wireguard-go/tun"
)

const (
	fieldOff  fieldName = "off"
	fieldPkts fieldName = "pkts"
)

// groToWrite mirrors the unexported wireguard-go type that handleGRO fills.
type groToWrite struct {
	iovs [][][]byte
	//lint:ignore U1000 The linknamed groToWrite ABI includes this field.
	allocated int
}

//go:linkname wgHandleVirtioRead github.com/tailscale/wireguard-go/tun.handleVirtioRead
func wgHandleVirtioRead(in, slab []byte, packets []tun.ReadPacket) (int, error)

//go:linkname wgHandleGRO github.com/tailscale/wireguard-go/tun.handleGRO
func wgHandleGRO(bufs [][]byte, offset int, tcpTable, udpTable unsafe.Pointer, gro int, wi *groToWrite) error

//go:linkname wgNewTCPGROTable github.com/tailscale/wireguard-go/tun.newTCPGROTable
func wgNewTCPGROTable() unsafe.Pointer

//go:linkname wgNewUDPGROTable github.com/tailscale/wireguard-go/tun.newUDPGROTable
func wgNewUDPGROTable() unsafe.Pointer

//go:linkname wgNewGROToWrite github.com/tailscale/wireguard-go/tun.newGROToWrite
func wgNewGROToWrite() groToWrite

const vnetHdrLen = 10

// The oracle protocol uses little-endian virtio fields on all hosts.
func convertVnetOrder(hdr []byte, from, to binary.ByteOrder) {
	if len(hdr) < vnetHdrLen {
		return
	}
	for i := 2; i < vnetHdrLen; i += 2 {
		to.PutUint16(hdr[i:], from.Uint16(hdr[i:]))
	}
}

func init() {
	registerOp(oracleOp{
		name:        "tun_gso_split",
		requestKeys: []fieldName{fieldHex},
		generate:    generateGSOFrame,
		reference:   referenceGSOSplit,
	})
	registerOp(oracleOp{
		name:        "tun_gro",
		requestKeys: []fieldName{fieldOff, fieldPkts},
		generate:    generateGROBatch,
		reference:   referenceGRO,
	})
}

// offloadFlow is one transport flow: family, protocol, addresses and ports.
type offloadFlow struct {
	v6, udp  bool
	src, dst []byte
	sport    uint16
	dport    uint16
}

func randomFlow(r *rand.Rand) offloadFlow {
	f := offloadFlow{v6: oneIn(r, 2), udp: oneIn(r, 3), sport: uint16(1 + r.Intn(3)), dport: 443}
	n := 4
	if f.v6 {
		n = 16
	}
	f.src, f.dst = make([]byte, n), make([]byte, n)
	r.Read(f.src)
	r.Read(f.dst)
	f.src[n-1] = byte(r.Intn(2)) // collide flows now and then
	return f
}

func onesSum(b []byte, sum uint32) uint32 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return uint16(sum)
}

// buildPacket lays out an IP packet with a transport header of l4 bytes (options
// included) and payload bytes, all checksums valid.
func (f offloadFlow) buildPacket(r *rand.Rand, l4, payload int, seq uint32, flags byte) []byte {
	iph := 20
	if f.v6 {
		iph = 40
	}
	p := make([]byte, iph+l4+payload)
	r.Read(p[iph+l4:])
	proto := byte(6)
	if f.udp {
		proto = 17
	}
	if f.v6 {
		p[0] = 0x60
		binary.BigEndian.PutUint16(p[4:], uint16(l4+payload))
		p[6], p[7] = proto, 64
		copy(p[8:], f.src)
		copy(p[24:], f.dst)
	} else {
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
		binary.BigEndian.PutUint16(p[4:], uint16(r.Intn(65536)))
		p[6], p[8], p[9] = 0x40, 64, proto
		copy(p[12:], f.src)
		copy(p[16:], f.dst)
		binary.BigEndian.PutUint16(p[10:], ^fold(onesSum(p[:20], 0)))
	}
	t := p[iph:]
	binary.BigEndian.PutUint16(t, f.sport)
	binary.BigEndian.PutUint16(t[2:], f.dport)
	if f.udp {
		binary.BigEndian.PutUint16(t[4:], uint16(l4+payload))
	} else {
		binary.BigEndian.PutUint32(t[4:], seq)
		binary.BigEndian.PutUint32(t[8:], 1)
		t[12] = byte(l4/4) << 4
		t[13] = flags
		binary.BigEndian.PutUint16(t[14:], 3000)
		for i := 20; i < l4; i++ {
			t[i] = byte(i) // equal options across a flow
		}
	}
	f.fixChecksums(p)
	return p
}

func (f offloadFlow) iph() int {
	if f.v6 {
		return 40
	}
	return 20
}

// pseudoSum is the pseudo-header sum for a transport payload of n bytes.
func (f offloadFlow) pseudoSum(p []byte, n int) uint32 {
	proto := uint32(6)
	if f.udp {
		proto = 17
	}
	return onesSum(p[f.iph()-2*len(f.src):f.iph()], proto+uint32(n))
}

func (f offloadFlow) csumOffset() int {
	if f.udp {
		return 6
	}
	return 16
}

// fixChecksums recomputes the IPv4 header and transport checksums.
func (f offloadFlow) fixChecksums(p []byte) {
	iph := f.iph()
	if !f.v6 {
		p[10], p[11] = 0, 0
		binary.BigEndian.PutUint16(p[10:], ^fold(onesSum(p[:20], 0)))
	}
	t := p[iph:]
	t[f.csumOffset()], t[f.csumOffset()+1] = 0, 0
	binary.BigEndian.PutUint16(t[f.csumOffset():], ^fold(onesSum(t, f.pseudoSum(p, len(t)))))
}

// generateGSOFrame draws a frame as the kernel builds one, then bends its header.
func generateGSOFrame(r *rand.Rand) fields {
	if oneIn(r, 20) {
		return fields{values: fieldValues{fieldHex: randomHex(r, r.Intn(200))}}
	}
	f := randomFlow(r)
	l4 := 8
	if !f.udp {
		l4 = 20 + 4*r.Intn(11)
	}
	gso := 1 + r.Intn(1400)
	payload := r.Intn(4000)
	if gso < 64 {
		payload = r.Intn(600)
	}
	flags := []byte{0x10, 0x18, 0x19, 0x11, 0x02}[r.Intn(5)]
	pkt := f.buildPacket(r, l4, payload, r.Uint32(), flags)
	iph, csumOffset := f.iph(), f.csumOffset()
	gsoType := byte(1)
	if f.v6 {
		gsoType = 4
	}
	if f.udp {
		gsoType = 5
	}
	hdr := make([]byte, vnetHdrLen)
	hdr[0] = byte(r.Intn(2)) // VIRTIO_NET_HDR_F_NEEDS_CSUM
	hdr[1] = gsoType
	binary.LittleEndian.PutUint16(hdr[2:], uint16(iph+l4))
	binary.LittleEndian.PutUint16(hdr[4:], uint16(gso))
	binary.LittleEndian.PutUint16(hdr[6:], uint16(iph))
	binary.LittleEndian.PutUint16(hdr[8:], uint16(csumOffset))
	if hdr[0] == 1 {
		// The kernel leaves the pseudo-header sum in place of the checksum.
		binary.BigEndian.PutUint16(pkt[iph+csumOffset:], fold(f.pseudoSum(pkt, len(pkt)-iph)))
	}
	switch r.Intn(12) {
	case 0:
		hdr[1] = 0 // VIRTIO_NET_HDR_GSO_NONE
	case 1:
		hdr[1] = byte(r.Intn(256))
	case 2:
		binary.LittleEndian.PutUint16(hdr[2+2*r.Intn(4):], uint16(r.Intn(200)))
	case 3:
		pkt = pkt[:r.Intn(len(pkt)+1)]
	case 4:
		// A UDP packet with under 5 payload bytes ends before byte 12. Draw anyway, so
		// later cases stay the same.
		if b := byte(r.Intn(256)); iph+12 < len(pkt) {
			pkt[iph+12] = b
		}
	case 5:
		pkt[0] = byte(r.Intn(256))
	}
	return encoded(append(hdr, pkt...))
}

func referenceGSOSplit(in fields) fields {
	frame := unhex(in.get(fieldHex))
	convertVnetOrder(frame, binary.LittleEndian, binary.NativeEndian)
	packets := make([]tun.ReadPacket, len(frame)+1)
	for size := 1 << 16; ; size *= 2 {
		slab := make([]byte, size)
		n, err := wgHandleVirtioRead(append([]byte(nil), frame...), slab, packets)
		if errors.Is(err, tun.ErrTooManySegments) {
			continue
		}
		if err != nil {
			return fail("invalid")
		}
		out := []byte{}
		for _, p := range packets[:n] {
			out = binary.BigEndian.AppendUint16(out, uint16(p.Size))
			out = append(out, slab[p.Offset:p.Offset+p.Size]...)
		}
		return encoded(out)
	}
}

// generateGROBatch draws a few flows' packet trains, mostly in order, with the
// disturbances handleGRO must judge: reordering, PSH, size changes, other flags,
// unequal IP fields or options, bad checksums, fragments and junk.
func generateGROBatch(r *rand.Rand) fields {
	flows := make([]offloadFlow, 1+r.Intn(4))
	seqs := make([]uint32, len(flows))
	for i := range flows {
		flows[i] = randomFlow(r)
		seqs[i] = r.Uint32()
	}
	l4 := 20 + 12*r.Intn(2)
	var pkts [][]byte
	for i, count := 0, 1+r.Intn(40); i < count; i++ {
		k := r.Intn(len(flows))
		f := flows[k]
		size := []int{100, 100, 100, 1240, 1, 60}[r.Intn(6)]
		flags := byte(0x10)
		switch r.Intn(10) {
		case 0:
			flags = 0x18
		case 1:
			flags = []byte{0x11, 0x02, 0x12, 0x04, 0x19}[r.Intn(5)]
		}
		ln := l4
		if f.udp {
			ln = 8
		}
		p := f.buildPacket(r, ln, size, seqs[k], flags)
		seqs[k] += uint32(size)
		pkts = append(pkts, disturb(r, p, f))
	}
	if oneIn(r, 4) && len(pkts) > 1 {
		i := r.Intn(len(pkts) - 1)
		pkts[i], pkts[i+1] = pkts[i+1], pkts[i]
	}
	var b []byte
	for _, p := range pkts {
		b = binary.BigEndian.AppendUint16(b, uint16(len(p)))
		b = append(b, p...)
	}
	off := 0
	if oneIn(r, 4) {
		off = 1 + r.Intn(3)
	}
	return fields{values: fieldValues{fieldPkts: hex.EncodeToString(b), fieldOff: hex.EncodeToString([]byte{byte(off)})}}
}

func disturb(r *rand.Rand, p []byte, f offloadFlow) []byte {
	iph := f.iph()
	switch r.Intn(25) {
	case 0: // bad transport checksum
		p[len(p)-1] ^= 0x5a
		return p
	case 1: // TTL or hop limit
		p[8-boolInt(f.v6)]++
	case 2: // ToS or traffic class
		p[1] ^= 0x10
	case 3: // IPv4 fragment flags or offset, or the DF bit
		if !f.v6 {
			p[6] = []byte{0x20, 0x00, 0x41}[r.Intn(3)]
		}
	case 4: // IP length disagrees
		p[3+2*boolInt(f.v6)]++
	case 5: // acknowledgment, or option bytes
		at := iph + 11
		if len(p) > iph+32 && oneIn(r, 2) {
			at = iph + 21
		}
		if !f.udp {
			p[at]++
		}
	case 6: // IPv4 header length
		if !f.v6 {
			p[0] = 0x46
		}
		return p
	case 7:
		return p[:1+r.Intn(len(p))]
	case 8:
		q := make([]byte, 1+r.Intn(80))
		r.Read(q)
		return q
	default:
		return p
	}
	f.fixChecksums(p)
	return p
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func referenceGRO(in fields) fields {
	raw := unhex(in.get(fieldPkts))
	var bufs [][]byte
	for len(raw) >= 2 {
		n := int(binary.BigEndian.Uint16(raw))
		buf := make([]byte, vnetHdrLen+n)
		copy(buf[vnetHdrLen:], raw[2:2+n])
		bufs = append(bufs, buf)
		raw = raw[2+n:]
	}
	wi := wgNewGROToWrite()
	off := int(unhex(in.get(fieldOff))[0])
	if wgHandleGRO(bufs, vnetHdrLen, wgNewTCPGROTable(), wgNewUDPGROTable(), off, &wi) != nil {
		return fail("invalid")
	}
	out := []byte{}
	for _, iov := range wi.iovs {
		convertVnetOrder(iov[0], binary.NativeEndian, binary.LittleEndian)
		out = append(out, byte(len(iov)))
		for _, v := range iov {
			out = binary.BigEndian.AppendUint16(out, uint16(len(v)))
			out = append(out, v...)
		}
	}
	return encoded(out)
}
