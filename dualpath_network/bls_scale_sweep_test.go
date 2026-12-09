//go:build integration

package main

import (
	"fmt"
	"sort"
	"testing"
	"time"

	bls "cross-chain/solver_validator/internal/bls"
)

// TestBLSScaleSweep measures, for a growing committee, the on-chain gas of one
// settlement certificate and the off-chain time to sign q+1 shares and aggregate
// them into one BLS signature.
//
// Quorum: f = (n-1)/3, q is the smallest value with 2q > n+f, and a stateless
// settlement needs q+1 shares.
func TestBLSScaleSweep(t *testing.T) {
	for _, n := range []int{6, 10, 15, 20, 25, 30, 35, 40, 45, 50} {
		f := (n - 1) / 3
		q := 0
		for 2*q <= n+f {
			q++
		}
		shares := q + 1
		if shares > n {
			t.Fatalf("n=%d: quorum %d exceeds committee", n, shares)
		}
		r := accountableLifecycle(t, 1, n, q, n+1, n+2)

		// off-chain generation: q+1 BLS signatures over one digest, then one aggregation
		fx := accountableFixture(t, n, q)
		digest := make([]byte, 32)
		for i := range digest {
			digest[i] = byte(i + 1)
		}
		var samples []time.Duration
		for round := 0; round < 5; round++ {
			start := time.Now()
			sigs := make([][]byte, 0, shares)
			for i := 0; i < shares; i++ {
				sig, e := bls.Sign(fx.ikms[i], digest)
				if e != nil {
					t.Fatal(e)
				}
				sigs = append(sigs, sig)
			}
			agg, e := bls.Aggregate(sigs)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = bls.SignatureEIP(agg); e != nil {
				t.Fatal(e)
			}
			samples = append(samples, time.Since(start))
		}
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		median := samples[len(samples)/2]

		fmt.Printf("SWEEP n=%d f=%d q=%d shares=%d create=%d fill=%d settle=%d total=%d cert=%d gen_us=%d\n", n, f, q, shares, r.Create, r.Fill, r.Settle, r.Total, r.Cert, median.Microseconds())
	}
}




