package main

import (
	"testing"

	kg "keyguard"
)

func TestSakanaFuguMaxPrices(t *testing.T) {
	prices := sakanaPrices(kg.Price{})
	v2 := kg.Price{InPerM: 1, OutPerM: 4.5}
	for _, model := range []string{"fugu-max-v2.0", "fugu-max"} {
		if got := prices[model]; got != v2 {
			t.Errorf("%s: got %+v, want %+v", model, got, v2)
		}
	}
	if got, want := prices["fugu-max-v1.0"], (kg.Price{InPerM: 2, OutPerM: 6}); got != want {
		t.Errorf("fugu-max-v1.0: got %+v, want %+v", got, want)
	}
	if _, ok := prices["fugu-max-unknown"]; ok {
		t.Fatal("unknown model must not be present in the allowlist")
	}
}
