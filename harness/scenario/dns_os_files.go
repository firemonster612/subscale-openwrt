// Give a node a private /etc, /run and /tmp with the DNS files of one OS mode, and read them back.

package scenario

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

const dnsInitial = "# router DHCP configuration\nnameserver 192.0.2.53\nsearch lan.example\n"

// dnsOSFiles is what every mode starts from; a mode's files replace or add to it.
var dnsOSFiles = map[string]string{
	"dns-etc/resolv.conf":   dnsInitial,
	"dns-etc/nsswitch.conf": "hosts: files dns\n",
	// Usage: dns-launch NODE-DIR [OPTION...] -- COMMAND..., each OPTION a dnsLaunchOption.
	"dns-launch": `#!/bin/sh
set -eu
node=$1
shift
bind= readonly= openresolv= direct_path= debian=
while [ "$1" != -- ]; do
  case $1 in
    bind) bind=1 ;;
    readonly) readonly=1 ;;
    openresolv) openresolv=1 ;;
    debian) debian=1 ;;
    direct-path) direct_path=1 ;;
    *) echo "dns-launch: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
shift
mount --make-rprivate /
mount --bind "$node/dns-etc" /etc
mount --bind "$node/dns-run" /run
mount --bind "$node/dns-tmp" /tmp
if [ -n "$bind" ]; then
  mount --bind "$node/dns-tmp/bound" /etc/resolv.conf
fi
if [ -n "$readonly" ]; then
  mount -o remount,bind,ro /etc
fi
if [ -n "$openresolv" ]; then
  printf 'nameserver 192.0.2.53\nsearch lan.example\n' | /usr/sbin/resolvconf -a eth0.dhcp
fi
if [ -n "$debian" ]; then
  mount --bind "$node/dns-lib" /usr/lib/resolvconf
fi
if [ -n "$direct_path" ]; then
  export PATH="$node/dns-bin:/usr/bin:/bin"
fi
exec "$@"
`,
	"dns-bin/resolvconf": `#!/bin/sh
set -eu
node=${0%/dns-bin/resolvconf}
printf '%s\n' "$*" >> "$node/commands"
if [ "$1" = '-m' ] || [ "$1" = '-a' ]; then
  cat > "$node/submitted"
  if [ -f "$node/slow" ]; then touch "$node/blocked"; sleep 2; fi
  exec /usr/sbin/resolvconf "$@" < "$node/submitted"
fi
exec /usr/sbin/resolvconf "$@"
`,
}

// dnsLaunchOption is an option of the dns-launch script, which sets up the private
// /etc, /run and /tmp and then runs the daemon.
type dnsLaunchOption string

const (
	// dnsBindResolv bind-mounts dns-tmp/bound over /etc/resolv.conf.
	dnsBindResolv dnsLaunchOption = "bind"
	// dnsReadonlyEtc remounts the private /etc read-only.
	dnsReadonlyEtc dnsLaunchOption = "readonly"
	// dnsOpenresolv primes openresolv with the DHCP configuration.
	dnsOpenresolv dnsLaunchOption = "openresolv"
	// dnsDebian provides the Debian list-records helper in the mount namespace.
	dnsDebian dnsLaunchOption = "debian"
	// dnsDirectPath leaves only dns-bin and the system directories on the PATH.
	dnsDirectPath dnsLaunchOption = "direct-path"
)

// openresolvFiles leave /etc/resolv.conf to openresolv, which dnsOpenresolv primes.
var openresolvFiles = map[string]string{"dns-etc/resolvconf.conf": "resolv_conf=/etc/resolv.conf\n"}

// dnsOSPlain is a writable /etc/resolv.conf from DHCP and a resolvconf command
// that logs and forwards each call.
var dnsOSPlain = dnsOSMode{name: "plain", after: dnsOSTrample}

// dnsOSLAN resolves through the bridge, with no resolvconf on the PATH.
var dnsOSLAN = dnsOSMode{name: "lan", omit: []string{"dns-bin/resolvconf"}, launch: []dnsLaunchOption{dnsDirectPath},
	files: map[string]string{"dns-etc/resolv.conf": "nameserver " + bridgeIP + "\nsearch lan.example\n"}}

// prepareDNSOS writes mode's files under the node's directory and sets the node to
// launch its daemon inside them, with dns-bin first on its PATH. The daemon's
// entire /etc is private: backing up or replacing a symlink must affect
// directory entries, which a bind mount of just resolv.conf cannot test.
func prepareDNSOS(n *node, mode dnsOSMode) error {
	n.launcher = mode.launcher(n.dir)
	n.env = append(n.env, "PATH="+filepath.Join(n.dir, "dns-bin")+":"+os.Getenv("PATH"))
	for _, name := range []string{"dns-etc", "dns-run", "dns-tmp", "dns-bin"} {
		if err := os.MkdirAll(filepath.Join(n.dir, name), 0o755); err != nil {
			return err
		}
	}
	files := map[string]string{}
	for name, text := range dnsOSFiles {
		files[name] = text
	}
	for _, name := range mode.omit {
		delete(files, name)
	}
	for name, text := range mode.files {
		files[name] = text
	}
	if mode.symlink {
		files["dns-tmp/resolv.conf"] = dnsInitial
		if err := os.Symlink("/tmp/resolv.conf", filepath.Join(n.dir, "dns-etc/resolv.conf")); err != nil {
			return err
		}
	}
	for name, text := range files {
		path := filepath.Join(n.dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
			return err
		}
	}
	return nil
}

// launcher is the command line that runs a daemon in dir inside this mode's files.
func (mode dnsOSMode) launcher(dir string) []string {
	argv := []string{"unshare", "-m", "sh", filepath.Join(dir, "dns-launch"), dir}
	for _, option := range mode.launch {
		argv = append(argv, string(option))
	}
	return append(argv, "--")
}

type dnsFile struct {
	Contents *string `json:"contents,omitempty"`
	Target   *string `json:"target,omitempty"`
	Type     string  `json:"type"`
}

func (f dnsFile) contents() string {
	if f.Contents == nil {
		return ""
	}
	return *f.Contents
}

func (f dnsFile) String() string {
	fields := map[string]string{"type": f.Type}
	if f.Contents != nil {
		fields["contents"] = *f.Contents
	}
	if f.Target != nil {
		fields["target"] = *f.Target
	}
	return fmt.Sprint(fields)
}

// file reads the node's private /etc/name as the daemon sees it under this mode.
func (mode dnsOSMode) file(n *node, name string) (dnsFile, error) {
	path := filepath.Join(n.dir, "dns-etc", name)
	if name == "resolv.conf" && slices.Contains(mode.launch, dnsBindResolv) {
		path = filepath.Join(n.dir, "dns-tmp/bound")
	}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return dnsFile{Type: "absent"}, nil
	}
	if err != nil {
		return dnsFile{}, err
	}
	result := dnsFile{Type: "file"}
	if st.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		// The symlink may already have been replaced by a regular file.
		if os.IsNotExist(err) || errors.Is(err, syscall.EINVAL) {
			return dnsFile{Type: "absent"}, nil
		}
		if err != nil {
			return dnsFile{}, err
		}
		result.Type, result.Target = "symlink", &target
		if target == "/tmp/resolv.conf" {
			path = filepath.Join(n.dir, "dns-tmp/resolv.conf")
		} else {
			return dnsFile{}, fmt.Errorf("unexpected DNS symlink %q", target)
		}
	}
	content, err := os.ReadFile(path)
	// Replacement may move the file between Lstat and ReadFile.
	if os.IsNotExist(err) {
		return dnsFile{Type: "absent"}, nil
	}
	contents := string(content)
	result.Contents = &contents
	return result, err
}
