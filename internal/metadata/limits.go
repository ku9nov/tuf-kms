package metadata

import (
	"fmt"
	"strings"
)

// Mirrors faynoSync/server/tuf/utils/utils.go. Submitting metadata that exceeds
// these bounds is rejected by the server, so we catch it locally instead.
const (
	MinExpirationDays = 1

	MaxRootExpirationDays      = 365
	MaxTargetsExpirationDays   = 180
	MaxSnapshotExpirationDays  = 30
	MaxTimestampExpirationDays = 7
	MaxDelegatedExpirationDays = 180
)

func MaxExpirationDays(role string) int {
	switch strings.ToLower(role) {
	case "root":
		return MaxRootExpirationDays
	case "targets":
		return MaxTargetsExpirationDays
	case "snapshot":
		return MaxSnapshotExpirationDays
	case "timestamp":
		return MaxTimestampExpirationDays
	default:
		return MaxDelegatedExpirationDays
	}
}

// Below these a document is still valid for the server but almost certainly a
// typo: the role would need another signing ceremony almost immediately.
func MinSaneExpirationDays(role string) int {
	switch strings.ToLower(role) {
	case "root":
		return 30
	case "targets", "snapshot":
		return 2
	case "timestamp":
		return 1
	default:
		return 7
	}
}

func CheckExpiration(role string, days int) error {
	max := MaxExpirationDays(role)
	if days < MinExpirationDays || days > max {
		return fmt.Errorf("%s expiration %d is out of range, allowed %d..%d days", role, days, MinExpirationDays, max)
	}
	return nil
}

func CheckThreshold(role string, threshold, keyCount int) error {
	if threshold < 1 {
		return fmt.Errorf("%s threshold must be at least 1", role)
	}
	if threshold > keyCount {
		return fmt.Errorf("%s threshold %d exceeds the %d key(s) available: the role would be impossible to sign", role, threshold, keyCount)
	}
	return nil
}
