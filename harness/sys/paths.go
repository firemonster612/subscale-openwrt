// Where the harness finds the repository, the programs it runs and the SDK inside the
// dev container, and where it keeps run artifacts. Every fixed path is here.

package sys

import (
	"fmt"
	"os"
	"path/filepath"
)

// Paths inside the dev container, which mounts the repository at /work, the SDK at
// /sdk and the pinned reference at /opt/ref.
const (
	repoRoot = "/work"
	refDir   = "/opt/ref"
	// HarnessDir is this Go module's directory.
	HarnessDir = repoRoot + "/harness"
	// HarnessModfile is the harness module file make builds with, which
	// replaces golang.org/x/crypto with the SSH oracle's copy.
	HarnessModfile = repoRoot + "/build/netmap-harness.mod"
	// SDKSysroot is the SmartOS SDK's aarch64 root file system, for qemu.
	SDKSysroot = "/sdk/target-aarch64_cortex-a53_musl/root-cascade"
	resultsDir = repoRoot + "/.cache/harness"
)

// RepoFile returns the path of rel, a path relative to the repository root.
func RepoFile(rel string) string {
	return filepath.Join(repoRoot, rel)
}

// ImplBinary returns the executable of implementation impl ("ref" or "ours")
// for name ("tailscaled" or "tailscale"). OURS_BIN overrides our multicall binary.
// It fails, saying how to get the executable, when it does not exist.
func ImplBinary(impl, name string) (string, error) {
	var binary, missing string
	switch impl {
	case "ref":
		binary, missing = RefBinary(name), "set REF_DIR to a directory holding the reference build"
	case "ours":
		binary, missing = os.Getenv("OURS_BIN"), "build it with `tools/dev make`, or set OURS_BIN to a built subscaled"
		if binary == "" {
			binary = NativeBinary("subscaled")
		}
	default:
		return "", fmt.Errorf("unknown implementation %q; expected ref, ours", impl)
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(binary); err != nil {
		return "", fmt.Errorf("%s %s: %w; %s", impl, name, err, missing)
	}
	return binary, nil
}

// RefBinary returns the pinned reference executable name, "tailscaled" or "tailscale".
// REF_DIR overrides /opt/ref, for the reference built with ts_omit_ tags.
func RefBinary(name string) string {
	dir := os.Getenv("REF_DIR")
	if dir == "" {
		dir = refDir
	}
	return filepath.Join(dir, name)
}

// HarnessBinary returns the running harness executable for worker and helper subprocesses.
func HarnessBinary() (string, error) {
	return os.Executable()
}

// TargetBinary returns the path of one of our programs built for target, a
// build directory name such as "x86_64-musl" or "sos-aarch64".
func TargetBinary(target, name string) string {
	return filepath.Join(repoRoot, "build", target, name)
}

// NativeBinary returns the path of one of our programs built for the native musl target.
func NativeBinary(name string) string {
	return TargetBinary("x86_64-musl", name)
}

// ResultDir creates a fresh, world-readable artifact directory under
// .cache/harness; callers print it so failures stay inspectable.
func ResultDir() (string, error) {
	if err := os.MkdirAll(resultsDir, 0o755); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(resultsDir, "run-")
	if err != nil {
		return "", err
	}
	return dir, os.Chmod(dir, 0o755)
}
