package main

import "testing"

func TestSpacedID(t *testing.T) {
	for in, want := range map[string]string{
		"123456":     "123 456",
		"7500090":    "7 500 090",
		"67537745":   "67 537 745",
		"750009006":  "750 009 006",
		"1184622611": "1 184 622 611",
		"abc12345":   "abc12345",
	} {
		if got := spacedID(in); got != want {
			t.Errorf("spacedID(%q) = %q, want %q", in, got, want)
		}
	}
}
