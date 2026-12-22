//go:build !darwin && !linux

package snapshot

import "io/fs"

// Without a change time to go by, every file is read every time.
func statKey(fs.FileInfo) (key, bool) { return key{}, false }
