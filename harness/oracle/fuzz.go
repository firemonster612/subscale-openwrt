// Package oracle fuzzes our C codecs and crypto against the pinned Go
// reference: each op streams reproducible hex requests to the C probe.
package oracle

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"time"

	"subscale/harness/command"
	"subscale/harness/sys"
)

type oracleOp struct {
	name        string
	site        string
	requestKeys []fieldName
	replyKeys   []fieldName // extra keys beyond hex and err
	limit       int         // caps slow operations below -n
	examples    []fields    // fixed cases before the random stream
	generate    func(*rand.Rand) fields
	reference   func(fields) fields
	// accept, when set, returns the reply as the comparison with want should see it: an
	// op whose correct answers differ from the reference's bytes (a fresh signature, an
	// equally valid alternative) maps an acceptable reply to want. Nil compares bytes.
	accept func(input, want, got fields) fields
}

// oracleOps keeps registration order, which is also the order of -op all.
var oracleOps []oracleOp

func registerOp(op oracleOp) {
	_, file, line, _ := runtime.Caller(1)
	op.site = fmt.Sprintf("%s:%d", filepath.Base(file), line)
	for _, prior := range oracleOps {
		if prior.name == op.name {
			panic(fmt.Sprintf("oracle operation %q registered at both %s and %s", op.name, prior.site, op.site))
		}
	}
	op.replyKeys = append([]fieldName{fieldHex, fieldErr}, op.replyKeys...)
	oracleOps = append(oracleOps, op)
}

func init() {
	registerOp(oracleOp{
		name: "echo", requestKeys: []fieldName{fieldHex},
		generate:  func(r *rand.Rand) fields { return fields{values: fieldValues{fieldHex: randomHex(r, r.Intn(1025))}} },
		reference: func(f fields) fields { return fields{values: fieldValues{fieldHex: f.get(fieldHex)}} },
	})
	command.Register("fuzz", func(ctx context.Context, args []string) error { return fuzz(ctx, args[1:]) })
}

func fuzz(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("fuzz", flag.ContinueOnError)
	op := fs.String("op", "all", "oracle operation or all")
	n := fs.Int("n", 1000, "cases per operation")
	probePath := fs.String("probe", sys.NativeBinary("cprobe"), "C oracle probe executable")
	seed := fs.Int64("seed", 1, "random seed")
	list := fs.Bool("list", false, "print each operation, where it is registered and its request fields, then exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *list {
		printOps()
		return nil
	}
	if *n < 1 {
		return errors.New("-n must be positive")
	}
	selected := []oracleOp{}
	for _, o := range oracleOps {
		if *op == "all" || *op == o.name {
			selected = append(selected, o)
		}
	}
	if len(selected) == 0 {
		return fmt.Errorf("unknown oracle operation %q", *op)
	}
	// Signing fresh 4096-bit RSA cases and checking P-256 in C takes minutes.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Hour)
	defer cancel()
	p, err := startProbe(ctx, *probePath)
	if err != nil {
		return err
	}
	missing := []string{}
	failed := false
	for _, o := range selected {
		result, err := runOp(p, o, *seed, *n)
		if err != nil {
			return errors.Join(err, p.finish())
		}
		failed = failed || result != opMatched
		if result == opMissing {
			missing = append(missing, o.name)
		}
	}
	if len(missing) != 0 {
		fmt.Printf("not implemented: %s\n", strings.Join(missing, ", "))
	}
	if err := p.finish(); err != nil {
		return err
	}
	if failed {
		return errors.New("oracle mismatch")
	}
	return nil
}

// printOps prints one line per operation in -op all order: name, registration site, request fields.
func printOps() {
	for _, o := range oracleOps {
		keys := make([]string, len(o.requestKeys))
		for i, k := range o.requestKeys {
			keys[i] = string(k)
		}
		fmt.Printf("%s %s %s\n", o.name, o.site, strings.Join(keys, ","))
	}
}

type opResult int

const (
	opMatched opResult = iota
	opMismatched
	opMissing
)

// runOp sends o's cases to the probe and prints PASS, or FAIL with the first mismatch.
func runOp(p *probe, o oracleOp, seed int64, n int) (opResult, error) {
	// Each op gets its own stream so -op all and -op O reproduce the same case.
	r := rand.New(rand.NewSource(seed))
	cases := n
	if o.limit > 0 && cases > o.limit {
		cases = o.limit
	}
	for i := 0; i < cases; i++ {
		var input fields
		if i < len(o.examples) {
			input = o.examples[i]
			input.values = maps.Clone(input.values)
		} else {
			input = o.generate(r)
			if input.generateErr != nil {
				return opMismatched, fmt.Errorf("%s seed %d case %d: generate request: %w", o.name, seed, i, input.generateErr)
			}
		}
		input = input.withKeys(o.name+" request", o.requestKeys)
		input.checkWrites()
		want := o.reference(input).withKeys(o.name+" reply", o.replyKeys)
		want.checkWrites()
		input.values[fieldOp] = o.name
		values, err := p.ask(input.values)
		if err != nil {
			return opMatched, err
		}
		got := fields{values: values, keys: o.replyKeys, scope: o.name + " probe reply"}
		validReplyKeys := true
		for key := range values {
			if !slices.Contains(o.replyKeys, key) {
				validReplyKeys = false
				break
			}
		}
		if validReplyKeys && o.accept != nil {
			got = o.accept(input, want, got)
			if got.keys == nil {
				got = got.withKeys(o.name+" accepted reply", o.replyKeys)
				got.checkWrites()
			}
		}
		if !validReplyKeys || !reflect.DeepEqual(want.values, got.values) {
			request, err := json.Marshal(input.values)
			if err != nil {
				return opMismatched, err
			}
			fmt.Printf("%s FAIL seed=%d case=%d\n", o.name, seed, i)
			if input.caseName != "" {
				fmt.Printf("regression: %s\n", input.caseName)
			}
			fmt.Printf("input: %s\nwant: %v\ngot: %v\n", request, want.values, got.values)
			if validReplyKeys && got.get(fieldErr) == "unknown op" {
				return opMissing, nil
			}
			return opMismatched, nil
		}
	}
	fmt.Printf("%s PASS n=%d seed=%d\n", o.name, cases, seed)
	return opMatched, nil
}
