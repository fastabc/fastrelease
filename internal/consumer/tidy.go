package consumer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Tidy a staged SDK, never the developer checkout; the consumer gets another
// fresh module cache. A synthetic same-cohort checksum is allowed only in this
// scratch tree. An authentic required external checksum must already exist in
// the target's *own* tracked go.sum, not just a sibling module's ledger.
func (s sandbox) tidy(ctx context.Context, root, cache, proxy string, f frozen, paths map[string]string, trusted ledger, exact bool) (err error) {
	mod := filepath.Join(root, "go.mod")
	sf := filepath.Join(root, "go.sum")
	original, err := os.ReadFile(mod)
	if err != nil {
		return err
	}
	originalSum, e := os.ReadFile(sf)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	existed := e == nil
	own := ledger{}
	if e = own.parse(originalSum, nil); e != nil {
		return e
	}
	defer func() {
		restore := os.WriteFile(mod, original, 0600)
		if existed {
			restore = errors.Join(restore, os.WriteFile(sf, originalSum, 0600))
		} else if e := os.Remove(sf); e != nil && !os.IsNotExist(e) {
			restore = errors.Join(restore, e)
		}
		err = errors.Join(err, restore)
	}()
	if err = write(sf, trusted.bytes()); err != nil {
		return err
	}
	if _, err = s.run(ctx, root, cache, proxy, "none", false, "mod", "tidy"); err != nil {
		return err
	}
	data, err := os.ReadFile(mod)
	if err != nil {
		return err
	}
	if !bytes.Equal(original, data) {
		return fmt.Errorf("%s: staged go.mod not tidy", f.mod.Dir)
	}
	changed, e := os.ReadFile(sf)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	sums := ledger{}
	if err = sums.parse(changed, func(p, version string) bool {
		return paths[p] != "" && (version == paths[p] || version == paths[p]+"/go.mod")
	}); err != nil {
		return err
	}
	for k, h := range sums {
		if own[k] != h {
			return fmt.Errorf("%s: missing or differing tracked external checksum for %s", f.mod.Dir, k)
		}
	}
	if exact {
		for k, h := range own {
			p, v, _ := strings.Cut(k, " ")
			if paths[p] != "" && (v == paths[p] || v == paths[p]+"/go.mod") {
				// Current cohort hashes were already authenticated by the caller.
				if trusted[k] != h {
					return fmt.Errorf("%s: differing tracked cohort checksum for %s", f.mod.Dir, k)
				}
				continue
			}
			if sums[k] != h {
				return fmt.Errorf("%s: obsolete tracked checksum for %s", f.mod.Dir, k)
			}
		}
	}
	return nil
}
