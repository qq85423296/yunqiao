package autoupdate

import (
	"fmt"
	"strings"
)

// CompareVersions compares two canonical stable versions. It returns -1, 0,
// or 1 when a is respectively older than, equal to, or newer than b.
func CompareVersions(a, b string) (int, error) {
	left, err := parseVersion(a)
	if err != nil {
		return 0, err
	}
	right, err := parseVersion(b)
	if err != nil {
		return 0, err
	}
	for i := range left {
		if result := compareDecimal(left[i], right[i]); result != 0 {
			return result, nil
		}
	}
	return 0, nil
}

func parseVersion(version string) ([3]string, error) {
	var parts [3]string
	if len(version) < len("v0.0.0") || version[0] != 'v' {
		return parts, fmt.Errorf("invalid version %q: want vMAJOR.MINOR.PATCH", version)
	}
	rest := version[1:]
	for i := 0; i < len(parts); i++ {
		part := rest
		if i < len(parts)-1 {
			separator := strings.IndexByte(rest, '.')
			if separator < 0 {
				return parts, fmt.Errorf("invalid version %q: want three numeric components", version)
			}
			part, rest = rest[:separator], rest[separator+1:]
		}
		if !canonicalDecimal(part) {
			return parts, fmt.Errorf("invalid version %q: components must be canonical unsigned decimals", version)
		}
		parts[i] = part
	}
	return parts, nil
}

func canonicalDecimal(value string) bool {
	if value == "" || (len(value) > 1 && value[0] == '0') {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func compareDecimal(a, b string) int {
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
