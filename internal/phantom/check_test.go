package phantom

import "testing"

// Check must agree with NewWorkspace, which the menus rely on to mark
// operations unavailable.
func TestCheckAgreesWithNewWorkspace(t *testing.T) {
	ws, err := NewWorkspace()
	if ws != nil {
		ws.Destroy()
	}
	if cerr := Check(); (cerr == nil) != (err == nil) {
		t.Fatalf("Check() = %v, NewWorkspace() error = %v", cerr, err)
	}
}
