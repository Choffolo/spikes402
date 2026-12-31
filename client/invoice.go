package client

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

// InvoiceSats reads the amount of a BOLT11 invoice, or of the fake
// backend's "lnfake<sats>sat1..." form, in whole satoshis. An invoice
// with no amount, or an amount that is not a whole number of sats, is
// refused: the client will not pay a sum it cannot see.
func InvoiceSats(invoice string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(invoice))
	s = strings.TrimPrefix(s, "lightning:")
	if strings.HasPrefix(s, "lnfake") {
		rest := strings.TrimPrefix(s, "lnfake")
		n, rest, ok := leadingInt(rest)
		if !ok || !strings.HasPrefix(rest, "sat1") || n < 1 {
			return 0, errors.New("unreadable invoice amount")
		}
		return n, nil
	}
	i := strings.LastIndexByte(s, '1')
	if i <= 0 || !strings.HasPrefix(s[:i], "ln") {
		return 0, errors.New("unreadable invoice amount")
	}
	hrp := strings.TrimPrefix(s[:i], "ln")
	switch {
	case strings.HasPrefix(hrp, "bcrt"):
		hrp = strings.TrimPrefix(hrp, "bcrt")
	case strings.HasPrefix(hrp, "bc"), strings.HasPrefix(hrp, "tb"):
		hrp = hrp[2:]
	default:
		return 0, errors.New("unreadable invoice amount")
	}
	if hrp == "" {
		return 0, errors.New("invoice has no amount")
	}
	n, rest, ok := leadingInt(hrp)
	if !ok || n < 1 {
		return 0, errors.New("invoice has no amount")
	}
	var sats int64
	switch rest {
	case "":
		if n > math.MaxInt64/100_000_000 {
			return 0, errors.New("invoice amount overflows")
		}
		sats = n * 100_000_000
	case "m":
		if n > math.MaxInt64/100_000 {
			return 0, errors.New("invoice amount overflows")
		}
		sats = n * 100_000
	case "u":
		if n > math.MaxInt64/100 {
			return 0, errors.New("invoice amount overflows")
		}
		sats = n * 100
	case "n":
		if n%10 != 0 {
			return 0, errors.New("invoice amount is not a whole number of sats")
		}
		sats = n / 10
	case "p":
		if n%10_000 != 0 {
			return 0, errors.New("invoice amount is not a whole number of sats")
		}
		sats = n / 10_000
	default:
		return 0, errors.New("unreadable invoice amount")
	}
	if sats < 1 {
		return 0, errors.New("invoice amount is not positive")
	}
	return sats, nil
}

func leadingInt(s string) (int64, string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 {
		return 0, s, false
	}
	n, err := strconv.ParseInt(s[:i], 10, 64)
	if err != nil {
		return 0, s, false
	}
	return n, s[i:], true
}
