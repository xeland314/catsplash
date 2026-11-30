package server

import (
	"testing"

	"github.com/xeland314/catsplash/state"
)

func TestOverQuota(t *testing.T) {
	cases := []struct {
		c    state.Client
		want bool
	}{
		{state.Client{MaxBytes: 0, BytesIn: 1 << 40}, false},
		{state.Client{MaxBytes: 100, BytesIn: 40, BytesOut: 59}, false},
		{state.Client{MaxBytes: 100, BytesIn: 40, BytesOut: 60}, true},
		{state.Client{MaxBytes: 100, BytesIn: 500}, true},
	}
	for i, tc := range cases {
		if got := overQuota(&tc.c); got != tc.want {
			t.Errorf("case %d: got %v want %v", i, got, tc.want)
		}
	}
}
