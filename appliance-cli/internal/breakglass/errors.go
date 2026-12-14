package breakglass

import (
	"errors"
	"fmt"
)

// ErrApplianceIDNotSet is returned when setup has not written identity yet.
var ErrApplianceIDNotSet = errors.New("appliance id not set (run setup first)")

// ActiveWindowError is returned when install is attempted during an open window.
type ActiveWindowError struct {
	NotAfter string
}

func (e *ActiveWindowError) Error() string {
	return fmt.Sprintf("a support window is already open until %s; revoke it first", e.NotAfter)
}
