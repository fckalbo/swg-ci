//go:build !windows

package dlp

import "time"

// Sensor is a no-op on non-Windows builds (Windows-first roadmap).
type Sensor struct {
	Token     string
	SyncRoots []string
	OnEvent   func(Event)
	Interval  time.Duration
}

func NewSensor(token string, syncRoots []string, onEvent func(Event)) *Sensor {
	return &Sensor{Token: token, SyncRoots: syncRoots, OnEvent: onEvent, Interval: 5 * time.Second}
}

func (s *Sensor) Start() {}
func (s *Sensor) Stop()  {}
