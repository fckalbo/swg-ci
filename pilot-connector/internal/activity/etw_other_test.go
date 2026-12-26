//go:build !windows

package activity

import (
	"errors"
	"testing"
)

// Off Windows there is no program-start source (design §3.2): the app adds none.
func TestNoProgramStartSourceOffWindows(t *testing.T) {
	src, err := NewProgramStartSource(ProgramStartOptions{})
	if src != nil || !errors.Is(err, ErrProgramStartsUnsupported) {
		t.Fatalf("%v, %v", src, err)
	}
}
