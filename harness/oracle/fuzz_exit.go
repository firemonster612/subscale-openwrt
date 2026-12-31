// Package oracle compares exit-node suggestions with deterministic ties.
package oracle

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"time"

	"tailscale.com/ipn/ipnlocal"
	"tailscale.com/tailcfg"
)

const (
	fieldLatency  fieldName = "latency"
	fieldPrevious fieldName = "previous"
)

func init() {
	registerOp(oracleOp{
		name:        "exit_suggest",
		requestKeys: []fieldName{fieldHex, fieldLatency, fieldPrevious},
		generate:    generateExit,
		reference:   referenceExit,
	})
}

func generateExit(r *rand.Rand) fields {
	mr := tailcfg.MapResponse{
		Node:    &tailcfg.Node{ID: 100},
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {RegionID: 1, Latitude: 40, Longitude: -70}}},
	}
	if oneIn(r, 10) {
		delete(mr.DERPMap.Regions, 1)
	}
	if oneIn(r, 4) {
		mr.Node.CapMap = tailcfg.NodeCapMap{"traffic-steering": {}}
	}
	if oneIn(r, 4) {
		if mr.Node.CapMap == nil {
			mr.Node.CapMap = tailcfg.NodeCapMap{}
		}
		mr.Node.CapMap["client-side-reachability"] = nil
	}
	geo := oneIn(r, 2)
	for i := range r.Intn(12) {
		online := !oneIn(r, 5)
		p := &tailcfg.Node{ID: tailcfg.NodeID(i + 1), StableID: tailcfg.StableNodeID(fmt.Sprint(i + 1)), Online: &online,
			AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			CapMap:     tailcfg.NodeCapMap{"suggest-exit-node": {}}}
		if oneIn(r, 5) {
			p.CapMap = nil
		}
		if oneIn(r, 5) {
			p.AllowedIPs = nil
		}
		if !geo {
			p.HomeDERP = tailcfg.DERPRegionID(r.Intn(3) + 1)
		}
		if !oneIn(r, 4) {
			p.Hostinfo = (&tailcfg.Hostinfo{Location: &tailcfg.Location{
				Latitude:  40 + float64(r.Intn(5))/10,
				Longitude: -70 + float64(r.Intn(5))/10,
				Priority:  r.Intn(5),
			}}).View()
		}
		mr.Peers = append(mr.Peers, p)
	}
	latency := make([]byte, 16)
	for i := 1; i < 4; i++ {
		if !oneIn(r, 3) {
			binary.BigEndian.PutUint32(latency[i*4:], uint32(r.Intn(3)+1)*10000)
		}
	}
	data, _ := json.Marshal(mr)
	return fields{values: fieldValues{
		fieldHex:      hex.EncodeToString(data),
		fieldLatency:  hex.EncodeToString(latency),
		fieldPrevious: hex.EncodeToString([]byte(fmt.Sprint(r.Intn(12) + 1))),
	}}
}

func referenceExit(f fields) fields {
	var mr tailcfg.MapResponse
	if err := json.Unmarshal(unhex(f.get(fieldHex)), &mr); err != nil {
		return fail("invalid")
	}
	nm := netmapOf(&mr)
	lat := unhex(f.get(fieldLatency))
	latencies := map[tailcfg.DERPRegionID]time.Duration{}
	for i := 1; i < 4; i++ {
		if v := binary.BigEndian.Uint32(lat[i*4:]); v != 0 {
			latencies[tailcfg.DERPRegionID(i)] = time.Duration(v) * time.Microsecond
		}
	}
	res, err := ipnlocal.OracleExitSuggest(nm, latencies, tailcfg.StableNodeID(unhex(f.get(fieldPrevious))))
	if err != nil {
		return fail(err.Error())
	}
	return encoded([]byte(res.ID))
}
