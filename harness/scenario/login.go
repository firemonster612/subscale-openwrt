// Build login and up arguments in the order the CLI observations record them.

package scenario

import (
	"fmt"
	"strconv"
	"time"
)

type loginOptions struct {
	hostname      string
	acceptDNS     bool
	netfilter     string
	timeout       time.Duration
	afterHostname []string
}

func loginArgs(prefix []string, url string, options loginOptions, extra ...string) []string {
	args := append(prefix, "--login-server="+url)
	if options.hostname != "" {
		args = append(args, "--hostname="+options.hostname)
	}
	args = append(args, options.afterHostname...)
	args = append(args, "--accept-dns="+strconv.FormatBool(options.acceptDNS))
	if options.netfilter != "" {
		args = append(args, "--netfilter-mode="+options.netfilter)
	}
	if options.timeout != 0 {
		args = append(args, "--timeout="+options.timeout.String())
	}
	return append(args, extra...)
}

// upArgs restates the normal login flags for up, including when changing settings.
func (n *node) upArgs(url string, timeout time.Duration, extra ...string) []string {
	return loginArgs([]string{"up"}, url, loginOptions{hostname: n.hostname(), netfilter: "off", timeout: timeout}, extra...)
}

func (n *node) hostname() string { return fmt.Sprintf("node%d", n.index) }
