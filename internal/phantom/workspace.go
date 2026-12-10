// Package phantom unpacks an identity's private folder into a RAM workspace
// and writes changes back.
package phantom

import "github.com/gh4rib/pqpg/internal/ramdir"

// Workspace is a RAM directory holding copies of an identity's files for
// one operation (see ramdir.Workspace).
type Workspace = ramdir.Workspace

// NewWorkspace creates a workspace under /dev/shm. It refuses to run when
// /dev/shm is missing or not tmpfs.
func NewWorkspace() (*Workspace, error) { return ramdir.NewWorkspace() }

// Check reports why NewWorkspace would refuse to run, or nil.
func Check() error { return ramdir.Check() }

// DestroyAll destroys every live workspace of this process and refuses new
// ones (see ramdir.DestroyAll).
func DestroyAll() { ramdir.DestroyAll() }
