// Compare store compaction with tka.Compact: random chains of up to 128 AUMs with forks and
// checkpoints whose AUMs have random ages, some within a minute of MinAge, compacted with
// random options, then compacted again later with another MinChain; after each, which AUMs
// survive, the last active ancestor, and the authority after it and after reopening the
// store. One case in 32 runs ours on a directory store, purging by rewriting files and
// reopening from them, so the second compaction starts from a store holding purged AUMs.

package oracle

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"math/rand"
	"slices"
	"strings"
	"time"

	"tailscale.com/tka"
)

const (
	fieldAgain fieldName = "again"
	fieldAge   fieldName = "age"
	fieldAges  fieldName = "ages"
	fieldAlts  fieldName = "alts"
	fieldDir   fieldName = "dir"
)

func init() {
	registerOp(oracleOp{
		name:        "tka_compact",
		requestKeys: []fieldName{fieldAgain, fieldAge, fieldAges, fieldBatches, fieldChain, fieldDir, fieldGenesis},
		replyKeys:   []fieldName{fieldAlts},
		generate:    generateTKACompact,
		reference:   referenceTKACompact,
		accept:      compactAlternative,
	})
}

// agedChonk is the reference's in-memory store with the commit times the case gives.
type agedChonk struct {
	*tka.Mem
	ages map[tka.AUMHash]time.Duration
}

func (c agedChonk) CommitTime(h tka.AUMHash) (time.Time, error) {
	if age, ok := c.ages[h]; ok {
		return time.Now().Add(-age), nil
	}
	return c.Mem.CommitTime(h)
}

// compactChain is a genesis and batches of AUMs its key signs, so each applies: NoOps,
// AddKeys and checkpoints, most extending the head and some forking from an older AUM. At
// most 24 checkpoints, so the sync offer (every checkpoint) stays within our 32 ancestors.
func compactChain(r *rand.Rand) (fields, []tka.AUMHash) {
	k := edKey(r)
	genesis := tkaGenesis(r, []ed25519.PrivateKey{k})
	hashes := []tka.AUMHash{genesis.Hash()}
	head, checkpoints := hashes[0], 0
	var batches [][]byte
	left := 8 + r.Intn(64)
	if oneIn(r, 4) {
		left = 64 + r.Intn(64) // up to our bound of 128 stored AUMs, the genesis included
	}
	for left > 0 {
		parent := head
		if oneIn(r, 5) {
			parent = hashes[r.Intn(len(hashes))]
		}
		forked := parent != head
		var batch [][]byte
		for n := 1 + r.Intn(min(left, 8)); n > 0; n-- {
			a := tka.AUM{MessageKind: tka.AUMNoOp, PrevAUMHash: append([]byte(nil), parent[:]...)}
			switch r.Intn(4) {
			case 0:
				if checkpoints < 24 {
					a.MessageKind, a.State = tka.AUMCheckpoint, genesis.State
					checkpoints++
				}
			case 1:
				a.MessageKind, a.Key = tka.AUMAddKey, &tka.Key{Kind: tka.Key25519, Votes: 1, Public: edPub(edKey(r))}
			}
			signAUM(&a, k)
			parent = a.Hash()
			hashes = append(hashes, parent)
			batch = append(batch, a.Serialize())
			left--
		}
		if !forked {
			head = parent
		}
		batches = append(batches, appendList(nil, batch...))
	}
	return fields{values: fieldValues{fieldGenesis: hex.EncodeToString(genesis.Serialize()),
		fieldBatches: hex.EncodeToString(appendList(nil, batches...))}}, hashes
}

func generateTKACompact(r *rand.Rand) fields {
	f, hashes := compactChain(r)
	minAge := []int{3600, 86400, 14 * 86400}[r.Intn(3)]
	young := []int{0, 2, 5, 9}[r.Intn(4)] // in tenths
	var ages []byte
	for i, h := range hashes {
		age := minAge + 60 + r.Intn(minAge) // old, a minute or more past the minimum
		if oneIn(r, 2) {                    // or by position, newer AUMs younger
			age = (len(hashes) - i) * (2*minAge/len(hashes) + 61)
		} else if r.Intn(10) < young {
			age = r.Intn(minAge - 60)
		}
		if oneIn(r, 8) { // a second or up to a minute either side of the boundary
			age = minAge + (1+r.Intn(59))*(1-2*r.Intn(2))
		}
		if age == minAge { // young or not depends on Go's clock between two reads
			age++
		}
		ages = binary.BigEndian.AppendUint32(append(ages, h[:]...), uint32(age))
	}
	// The second compaction, later by 0 to 2 MinAge, never landing an age on MinAge.
	later := []int{0, 60, minAge / 2, minAge, 2 * minAge}[r.Intn(5)]
	for clash := true; clash; {
		clash = false
		for at := 32; at < len(ages); at += 36 {
			if int(binary.BigEndian.Uint32(ages[at:]))+later == minAge {
				later, clash = later+1, true
			}
		}
	}
	f.set(fieldAges, hex.EncodeToString(ages))
	f.set(fieldChain, hex.EncodeToString(put16(nil, minChain(r))))
	f.set(fieldAge, hex.EncodeToString(binary.BigEndian.AppendUint32(nil, uint32(minAge))))
	f.set(fieldAgain, hex.EncodeToString(put16(binary.BigEndian.AppendUint32(nil, uint32(later)), minChain(r))))
	if oneIn(r, 32) { // its fsyncs cost about a third of a second a case
		f.set(fieldDir, "01")
	}
	return f
}

func minChain(r *rand.Rand) int { return []int{1, 2, 3, 4, 6, 8, 12, 24}[r.Intn(8)] }

// referenceTKACompact compacts copies of the replayed store several times: the reference
// walks Go maps, so where kept forks meet the active chain at the same depth the target it
// settles on may vary. Every outcome seen is an acceptable answer.
func referenceTKACompact(f fields) fields {
	a, storage, out, rejected := replayTKA(f)
	if rejected.values != nil {
		return rejected
	}
	var outs []string
	for i := 0; i < 16; i++ {
		if o := compactCopy(f, a.Clone(), storage.(*tka.Mem), out); !slices.Contains(outs, o) {
			outs = append(outs, o)
		}
	}
	if len(outs) == 1 {
		return fields{values: fieldValues{fieldHex: outs[0]}}
	}
	return fields{values: fieldValues{fieldAlts: strings.Join(outs, ",")}}
}

// compactCopy compacts a copy of storage with the case's ages and options; the reply hex.
func compactCopy(f fields, a *tka.Authority, storage *tka.Mem, out []byte) string {
	chonk := agedChonk{Mem: tka.ChonkMem(), ages: map[tka.AUMHash]time.Duration{}}
	all, _ := storage.AllAUMs()
	for _, h := range all {
		aum, _ := storage.AUM(h)
		_ = chonk.CommitVerifiedAUMs([]tka.AUM{aum})
	}
	if ancestor, _ := storage.LastActiveAncestor(); ancestor != nil {
		_ = chonk.SetLastActiveAncestor(*ancestor)
	}
	ages, again := unhex(f.get(fieldAges)), unhex(f.get(fieldAgain))
	minAge := time.Duration(binary.BigEndian.Uint32(unhex(f.get(fieldAge)))) * time.Second
	out, ok := compactOnce(slices.Clone(out), a, chonk, ages, 0,
		tka.CompactionOptions{MinChain: int(binary.BigEndian.Uint16(unhex(f.get(fieldChain)))), MinAge: minAge})
	if ok && len(again) == 6 {
		out, _ = compactOnce(out, a, chonk, ages, int(binary.BigEndian.Uint32(again)),
			tka.CompactionOptions{MinChain: int(binary.BigEndian.Uint16(again[4:])), MinAge: minAge})
	}
	return hex.EncodeToString(out)
}

// compactOnce compacts with every AUM of ages later seconds older; what it appends to out,
// and whether it succeeded.
func compactOnce(out []byte, a *tka.Authority, chonk agedChonk, ages []byte, later int, opts tka.CompactionOptions) ([]byte, bool) {
	for at := 0; at+36 <= len(ages); at += 36 {
		age := int(binary.BigEndian.Uint32(ages[at+32:])) + later
		chonk.ages[tka.AUMHash(ages[at:at+32])] = time.Duration(age) * time.Second
	}
	if err := a.Compact(chonk, opts); err != nil {
		return append(out, 1), false
	}
	out = append(out, 0)
	ancestor, _ := chonk.LastActiveAncestor()
	out = append(out, ancestor[:]...)
	for at := 0; at+36 <= len(ages); at += 36 {
		_, err := chonk.AUM(tka.AUMHash(ages[at : at+32]))
		out = append(out, b2u(err == nil))
	}
	return appendAuthority(out, a, chonk), true
}

// compactAlternative accepts our answer when it is one of the reference's outcomes.
func compactAlternative(_, want, got fields) fields {
	if want.get(fieldAlts) != "" && got.get(fieldHex) != "" && slices.Contains(strings.Split(want.get(fieldAlts), ","), got.get(fieldHex)) {
		return want
	}
	return got
}
