// The overlay's state for one test control server, kept in the field testcontrol_patch.py
// adds to Server, so it lives and dies with its server.

package testcontrol

import (
	"sync"
	"sync/atomic"
)

type serverExtras struct {
	rotation rotationHarness // guarded by Server.mu
	tka      atomic.Pointer[tkaHarness]
	tkaOnce  sync.Once
	holds    updateHolds
	pings    sync.Map // token => chan PingReply
}
