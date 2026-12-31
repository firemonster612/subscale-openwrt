package check

import "testing"

// The chain table's Go verdicts hold against the pinned Go x509, without the C probe.
func TestX509ChainCasesMatchGo(t *testing.T) {
	for _, c := range x509ChainCases() {
		fixture, bundle, err := c.generate()
		if err != nil {
			t.Fatal(err)
		}
		if err := goVerify(fixture, bundle); (err == nil) != c.want.goAccepts {
			t.Errorf("%s: Go accepts=%t, want %t (%s): %v", fixture.Name, err == nil, c.want.goAccepts, c.reason, err)
		}
	}
}
