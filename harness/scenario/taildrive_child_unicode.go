// Compare lookup by an alternate Unicode spelling and the names DAV reports.

package scenario

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func (c driveClient) unicodeNames(ctx context.Context, root string, lines *strings.Builder) error {
	const directory = "caf\u00e9"
	const file = "r\u00e9sum\u00e9.txt"
	const overwritten = "d\u00e9j\u00e0.txt"
	const body = "Unicode fixture\n"
	dir := filepath.Join(root, directory)
	if err := os.Mkdir(dir, 0755); err != nil {
		return err
	}
	fixed, err := http.ParseTime(driveFixedDate)
	if err != nil {
		return err
	}
	for _, name := range []string{file, overwritten} {
		disk := filepath.Join(dir, name)
		if err := os.WriteFile(disk, []byte(body), 0644); err != nil {
			return err
		}
		if err := os.Chtimes(disk, fixed, fixed); err != nil {
			return err
		}
	}

	const nfdDir = "/cafe%CC%81"
	const nfdFile = nfdDir + "/re%CC%81sume%CC%81.txt"
	const nfdTarget = nfdDir + "/de%CC%81ja%CC%80.txt"
	const lockPath = driveDocs + "/caf%C3%A9/re%CC%81sume%CC%81.txt"
	if err := c.unicodeLock(ctx, lockPath, filepath.Join(dir, "re\u0301sume\u0301.txt")); err != nil {
		return err
	}
	const displayname = "<propfind xmlns=\"DAV:\"><prop><displayname/></prop></propfind>"
	for _, tc := range []driveCase{
		{name: "unicode-get", method: "GET", path: driveDocs + nfdFile, code: 200},
		{name: "unicode-find", method: "PROPFIND", path: driveDocs + nfdFile, code: 207,
			header: driveHeader("Depth", "0"), body: displayname},
		{name: "unicode-list", method: "PROPFIND", path: driveDocs + nfdDir, code: 207,
			header: driveHeader("Depth", "1"), body: displayname, sortResponses: true},
		{name: "unicode-move", method: "MOVE", path: driveDocs + nfdFile, code: 204,
			header: http.Header{"Destination": {nfdTarget}, "Overwrite": {"T"}}},
	} {
		response, err := c.request(ctx, tc)
		if err != nil {
			return err
		}
		fmt.Fprintf(lines, "%s: %s\n", tc.name, response)
	}
	for _, name := range []string{file, overwritten} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			return fail("unicode MOVE left %q on disk, stat returned %v", name, err)
		}
	}
	moved, err := os.ReadFile(filepath.Join(dir, "de\u0301ja\u0300.txt"))
	if err != nil || string(moved) != body {
		return fail("unicode MOVE destination spelling or contents: %q, %v", moved, err)
	}
	return nil
}

func (c driveClient) unicodeLock(ctx context.Context, path, sibling string) error {
	res, _, err := c.exchange(ctx, driveCase{
		name: "unicode-lock", method: "LOCK", path: path, code: 200, body: driveLockInfo,
	})
	if err != nil {
		return err
	}
	if _, err := os.Stat(sibling); !os.IsNotExist(err) {
		return fail("unicode LOCK left a decomposed sibling, stat returned %v", err)
	}
	_, _, err = c.exchange(ctx, driveCase{
		name: "unicode-unlock", method: "UNLOCK", path: path, code: 204,
		header: driveHeader("Lock-Token", res.Header.Get("Lock-Token")),
	})
	return err
}
