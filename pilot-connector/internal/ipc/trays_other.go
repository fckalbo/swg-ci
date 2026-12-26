//go:build !windows

package ipc

// noTrays: off Windows there is no tray connection (the Linux session helper is AS-11's), so no
// session is ever alive and the activity sensor records nothing.
var noTrays = NewTrayRegistry()

// Trays says which sessions have their tray connected: none off Windows.
func (s *Server) Trays() *TrayRegistry { return noTrays }
