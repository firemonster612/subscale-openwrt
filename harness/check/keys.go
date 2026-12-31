// Fixed private keys, so the checks' keys are the same on every run.

package check

import (
	"encoding/hex"

	"tailscale.com/types/key"
)

// fixedKey returns 32 bytes counting up from first, wrapping at 256.
func fixedKey(first byte) [32]byte {
	var b [32]byte
	for i := range b {
		b[i] = first + byte(i)
	}
	return b
}

// fixedNodeKey is fixedKey(first) as a node private key.
func fixedNodeKey(first byte) key.NodePrivate {
	var k key.NodePrivate
	mustUnmarshalKey(&k, first)
	return k
}

// fixedMachineKey is fixedKey(first) as a machine private key.
func fixedMachineKey(first byte) key.MachinePrivate {
	var k key.MachinePrivate
	mustUnmarshalKey(&k, first)
	return k
}

func mustUnmarshalKey(k interface{ UnmarshalText([]byte) error }, first byte) {
	b := fixedKey(first)
	if err := k.UnmarshalText([]byte("privkey:" + hex.EncodeToString(b[:]))); err != nil {
		panic(err) // 32 bytes always decode
	}
}
