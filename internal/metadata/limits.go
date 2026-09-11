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
