package server

import (
	"errors"
	"io"
	"strings"
	"testing"
)

const (
	arpHeader = "IP address       HW type     Flags       HW address            Mask     Device\n"
	arpEntry  = "192.168.6.10     0x1         0x2         d2:d8:37:12:00:01     *        wlan0\n"
)

// stubARP replaces the ARP table for the duration of the test.
func stubARP(t *testing.T, open func() (io.ReadCloser, error)) {
	t.Helper()
	original := openARP
	openARP = open
	t.Cleanup(func() { openARP = original })
}

func TestGetMACFromIPRetriesMissingEntry(t *testing.T) {
	tests := []struct {
		name      string
		misses    int // reads that skip the entry before it shows up
		wantReads int
		wantErr   bool
	}{
		{"found on first read", 0, 1, false},
		{"found on last attempt", arpLookupAttempts - 1, arpLookupAttempts, false},
		{"never found", arpLookupAttempts, arpLookupAttempts, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reads := 0
			stubARP(t, func() (io.ReadCloser, error) {
				reads++
				table := arpHeader
				if reads > tt.misses {
					table += arpEntry
				}
				return io.NopCloser(strings.NewReader(table)), nil
			})
			mac, err := getMACFromIP("192.168.6.10")
			if (err != nil) != tt.wantErr {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tt.wantErr && mac != "d2:d8:37:12:00:01" {
				t.Errorf("unexpected MAC %q", mac)
			}
			if reads != tt.wantReads {
				t.Errorf("expected %d reads, got %d", tt.wantReads, reads)
			}
		})
	}
}

func TestGetMACFromIPOpenError(t *testing.T) {
	want := errors.New("no table")
	stubARP(t, func() (io.ReadCloser, error) { return nil, want })
	if _, err := getMACFromIP("192.168.6.10"); !errors.Is(err, want) {
		t.Errorf("expected %v, got %v", want, err)
	}
}
