package sysproxy

import (
	"reflect"
	"testing"
)

func TestPrioritizeDefaultService(t *testing.T) {
	in := []string{"Speedify", "Thunderbolt Bridge", "Wi-Fi", "iPhone USB"}
	want := []string{"iPhone USB", "Speedify", "Thunderbolt Bridge", "Wi-Fi"}
	got := prioritizeDefaultService(in, "iPhone USB")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if in[0] != "Speedify" {
		t.Fatal("input slice was mutated")
	}
}

func TestPrioritizeDefaultServiceUnknownIsStable(t *testing.T) {
	in := []string{"Wi-Fi", "iPhone USB"}
	got := prioritizeDefaultService(in, "Ethernet")
	if !reflect.DeepEqual(got, in) {
		t.Fatalf("got %v, want %v", got, in)
	}
}
