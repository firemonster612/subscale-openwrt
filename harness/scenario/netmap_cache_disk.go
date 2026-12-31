// Observe whether the coordination map has been written to disk.

package scenario

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"subscale/harness/sys"
)

func (c *cacheRun) cacheBytes() (int64, error) {
	path := filepath.Join(c.n.dir, "profile-data")
	var bytes int64
	err := filepath.WalkDir(path, func(path string, d fs.DirEntry, err error) error {
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Base(filepath.Dir(path)) != netmapCache {
			return nil
		}
		info, err := d.Info()
		if err == nil {
			bytes += info.Size()
		}
		return err
	})
	return bytes, err
}

func (c *cacheRun) recorded(want bool) error {
	ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer cancel()
	return sys.WaitFor(ctx, func() (bool, error) {
		n, err := c.cacheBytes()
		return (n > 0) == want, err
	})
}
