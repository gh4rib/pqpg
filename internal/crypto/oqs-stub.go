//go:build nooqs || !linux || !(amd64 || arm64)

package crypto

import "errors"

// OQSAvailable reports whether this build includes the liboqs engine.
const OQSAvailable = false

// errNoOQS is returned for every liboqs algorithm in a build without liboqs.
var errNoOQS = errors.New("this build of PQPG does not include liboqs")

// GetOQSKEM always fails: this build does not include liboqs.
func GetOQSKEM(string) (KEM, error) { return nil, errNoOQS }

// GetOQSDSA always fails: this build does not include liboqs.
func GetOQSDSA(string) (DSA, error) { return nil, errNoOQS }
