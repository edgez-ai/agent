package accesscontrol

import (
	"errors"
	"net/netip"
)

func reviewedCIDRs(values, proposed []string) ([]string, error) {
	if len(values) > 32 {
		return nil, errors.New("use at most 32 allowed networks")
	}
	if len(values) == 0 && len(proposed) > 0 {
		return nil, errors.New("this proposal requires an IP restriction")
	}
	prefixes := make([]netip.Prefix, 0, len(proposed))
	for _, value := range proposed {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("invalid network in proposal")
		}
		prefixes = append(prefixes, prefix.Masked())
	}
	ranges := make([]string, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, errors.New("enter an IPv4 or IPv6 network in CIDR notation")
		}
		prefix = prefix.Masked()
		allowed := len(prefixes) == 0
		for _, parent := range prefixes {
			if parent.Bits() <= prefix.Bits() && parent.Contains(prefix.Addr()) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, errors.New("allowed networks must be within the proposal's IP ranges")
		}
		if !seen[prefix] {
			ranges = append(ranges, prefix.String())
			seen[prefix] = true
		}
	}
	return ranges, nil
}
