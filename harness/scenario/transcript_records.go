// Transcript records shared across scenarios. Field order matches sorted JSON map keys.

package scenario

// cliResult is the transcript record of one CLI command. Fields are in key order, as the
// record was first written from a map.
type cliResult struct {
	Args   []string `json:"args"`
	Exit   int      `json:"exit"`
	Stderr string   `json:"stderr"`
	Stdout string   `json:"stdout"`
}

type lockCLIResult struct {
	Args   string `json:"args"`
	Exit   int    `json:"exit"`
	Stderr string `json:"stderr"`
	Stdout string `json:"stdout"`
}

type cliStreams struct {
	Exit   int    `json:"exit"`
	Stderr string `json:"stderr"`
	Stdout string `json:"stdout"`
}

type cliError struct {
	Exit   int    `json:"exit"`
	Stderr string `json:"stderr"`
}

type cliOutput struct {
	Exit   int    `json:"exit"`
	Stdout string `json:"stdout"`
}

type commandOutput struct {
	Exit   int    `json:"exit"`
	Output string `json:"output"`
}

type localAPICode struct {
	Body string `json:"body"`
	Code int    `json:"code"`
}

type localAPIStatus struct {
	Body   string `json:"body"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Status int    `json:"status"`
}
