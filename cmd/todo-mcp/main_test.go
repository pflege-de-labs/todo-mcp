package main

import (
	"context"
	"testing"
)

func TestRunRejectsBadEnv(t *testing.T) {
	if err := run(context.Background(), func(string) string { return "" }); err == nil {
		t.Fatal("want error")
	}
}
