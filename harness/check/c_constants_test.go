package check

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// TestConstantsMatchC fails when a C value the checks copy changes.
func TestConstantsMatchC(t *testing.T) {
	for _, tc := range []struct{ file, want, constant string }{
		{"test/control/controlcheck.c", fmt.Sprintf("node[i] = (uint8_t)(i + %d);", controlNodeKeySeed), "controlNodeKeySeed"},
		{"src/crypto/x509.h", fmt.Sprintf("#define X509_MAX_CHAIN %d\n", x509MaxChain), "x509MaxChain"},
		{"src/control/control.c", fmt.Sprintf("GOAL_LOGOUT ? %q", controlLogoutExpiry.Format(time.RFC3339)), "controlLogoutExpiry"},
	} {
		source, err := os.ReadFile("../../" + tc.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(source), tc.want) {
			t.Errorf("%s no longer says %s; set %s to the C value", tc.file, tc.want, tc.constant)
		}
	}
}
