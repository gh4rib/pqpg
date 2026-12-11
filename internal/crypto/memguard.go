package crypto

import "runtime"

// Wipe overwrites b with zeros. It is best effort: the garbage collector
// may have left copies of b elsewhere in memory, and memory may have been
// swapped to disk.
func Wipe(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
