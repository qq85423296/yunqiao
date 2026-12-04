package main

import "testing"

func TestCommandRejectsMissingUnknownAndPositionalArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"init"},
		{"init", "-config", "cfg", "-manifest", "m", "-signature", "s"},
		{"run"},
		{"run", "-config", "cfg", "positional"},
	} {
		if err := run(args); err == nil {
			t.Fatalf("run(%q) accepted invalid arguments", args)
		}
	}
}
