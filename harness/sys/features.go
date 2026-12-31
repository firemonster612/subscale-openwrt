// Read the omission metadata of the selected daemon binaries.

package sys

import (
	"debug/buildinfo"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

// DaemonOmits reports whether the selected build explicitly omits feature.
func DaemonOmits(impl, feature string) (bool, error) {
	binary, err := ImplBinary(impl, "tailscaled")
	if err != nil {
		return false, err
	}
	if impl == "ref" {
		info, err := buildinfo.ReadFile(binary)
		if err != nil {
			return false, fmt.Errorf("read reference build tags: %w", err)
		}
		for _, setting := range info.Settings {
			if setting.Key == "-tags" {
				tags := strings.FieldsFunc(setting.Value, func(r rune) bool {
					return r == ',' || unicode.IsSpace(r)
				})
				return slices.Contains(tags, "ts_omit_"+feature), nil
			}
		}
		return false, nil
	}
	stamp := filepath.Join(filepath.Dir(binary), "omit-tags")
	tags, err := os.ReadFile(stamp)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return slices.Contains(strings.Fields(string(tags)), feature), nil
}
