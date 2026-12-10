package main

import (
	"fmt"
	"io"
	"regexp"
	"strconv"
	"time"

	"github.com/gh4rib/pqpg/internal/app"
)

// Time estimates for the tall LMS/XMSS trees, so nobody starts a key that
// takes hours without being told.
//
// lmsSecondsPerLeaf is the time of one LMS tree pass per leaf, measured with
// lms-go on an 8-core desktop (2026-12-10): LMS_H10_W4 0.33 s, LMS_H10_W8
// 1.9 s per pass (W1/W2 extrapolated). lms-go rebuilds the whole tree for
// every signature, so each signature costs as much as generating the key,
// and creating an identity makes five passes: the key, three self-signatures
// and the revocation certificate. XMSS keeps its tree, so it signs in
// milliseconds; single-tree XMSS of height 20 still ran after 23 minutes of
// key generation on the same machine. XMSS^MT builds small subtrees (under
// 2 s).
var lmsSecondsPerLeaf = map[int]float64{1: 0.00017, 2: 0.0002, 4: 0.00032, 8: 0.00185}

const identityPasses = 5 // key generation + 3 self-signatures + revocation certificate

var (
	lmsParams  = regexp.MustCompile(`^LMS_H(\d+)_W(\d+)$`)
	xmssParams = regexp.MustCompile(`^XMSS-\w+_(\d+)_\d+$`)
)

// statefulCost estimates how long creating an identity with signature scheme
// sig and each later signature take. Both are 0 when quick.
func statefulCost(sig string) (create, sign time.Duration) {
	if m := lmsParams.FindStringSubmatch(sig); m != nil {
		h, _ := strconv.Atoi(m[1])
		w, _ := strconv.Atoi(m[2])
		perLeaf, ok := lmsSecondsPerLeaf[w]
		if !ok || h > 30 {
			return 0, 0
		}
		pass := time.Duration(float64(uint64(1)<<h) * perLeaf * float64(time.Second))
		return identityPasses * pass, pass
	}
	if m := xmssParams.FindStringSubmatch(sig); m != nil {
		if h, _ := strconv.Atoi(m[1]); h >= 16 {
			return 30 * time.Minute, 0 // a lower bound; see above
		}
	}
	return 0, 0
}

// slowAt is the estimate above which PQPG warns.
const slowAt = 30 * time.Second

// slowSuiteNote returns a short time warning for signature scheme sig, or ""
// if creating and using the key is quick.
func slowSuiteNote(sig string) string {
	create, sign := statefulCost(sig)
	switch {
	case create < slowAt:
		return ""
	case sign == 0:
		return fmt.Sprintf("%s or more to create", roughly(create))
	case sign < slowAt:
		return fmt.Sprintf("about %s to create", roughly(create))
	default:
		return fmt.Sprintf("about %s to create, %s per signature", roughly(create), roughly(sign))
	}
}

// warnSlowSigning tells the user before a signature with sig that will take
// long.
func warnSlowSigning(w io.Writer, sig string) {
	if _, sign := statefulCost(sig); sign >= slowAt {
		fmt.Fprintf(w, "[!] %s rebuilds its whole tree for every signature: this takes about %s.\n", sig, roughly(sign))
	}
}

// warnSlowSigningKey is warnSlowSigning for the identity in privDir.
func warnSlowSigningKey(w io.Writer, privDir string) {
	if p, err := app.LoadProfile(privDir); err == nil {
		warnSlowSigning(w, p.DSASuite)
	}
}

// roughly formats an estimate in one unit.
func roughly(d time.Duration) string {
	plural := func(n int64, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d < 2*time.Minute:
		return plural(int64(d.Round(time.Second)/time.Second), "second")
	case d < 2*time.Hour:
		return plural(int64(d.Round(time.Minute)/time.Minute), "minute")
	case d < 48*time.Hour:
		return plural(int64(d.Round(time.Hour)/time.Hour), "hour")
	default:
		return plural(int64(d.Round(24*time.Hour)/(24*time.Hour)), "day")
	}
}
