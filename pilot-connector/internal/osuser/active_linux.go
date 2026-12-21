//go:build linux

package osuser

import "context"

// ActiveSessionUID is the uid of the person at the PC: the active seat0 session that Interactive
// names (W7-LINUX L4: the service hands a safe-browsing open to that user's session helper). ok is
// false when nobody is signed in at the screen (greeter, lock screen of a system user, remote).
var ActiveSessionUID = activeSessionUID

func activeSessionUID() (uid uint32, ok bool, err error) {
	ctx := context.Background()
	active, _, err := seat0(ctx)
	if err != nil {
		return 0, false, err
	}
	if active == "" {
		return 0, false, nil
	}
	p, err := showSession(ctx, active)
	if err != nil {
		return 0, false, err
	}
	uid, ok = personSession(p, "active")
	return uid, ok, nil
}
