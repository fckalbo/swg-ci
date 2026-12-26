//go:build !windows

package activity

// NewProgramStartSource: program starts are recorded on Windows only (design §3.2). Elsewhere
// there is no source: the caller adds none.
func NewProgramStartSource(opts ProgramStartOptions) (Source, error) {
	return nil, ErrProgramStartsUnsupported
}
