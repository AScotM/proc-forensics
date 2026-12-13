package main

import (
	"encoding/binary"
	"fmt"
	"testing"
)

func TestAddress(t *testing.T) {
	word := binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
	if got := decodeIPv4(fmt.Sprintf("%08X", word)); got != "127.0.0.1" {
		t.Fatal(got)
	}
}
func TestRedaction(t *testing.T) {
	e := EnvironmentInfo{Variables: map[string]string{"TOKEN": "secret", "OTHER": "secret"}}
	redactEnvironment(&e)
	for _, v := range e.Variables {
		if v != "[REDACTED]" {
			t.Fatal(v)
		}
	}
}
func TestIdentity(t *testing.T) {
	d := ProcessDossier{Identity: Identity{PID: 1}, CPU: CPUInfo{StartTicks: 10}, Collection: CollectionInfo{BootID: "a", PIDNamespace: "pid:[1]"}}
	e := d
	e.Collection.BootID = "b"
	if compareDossiers(d, e).SameProcess {
		t.Fatal("different boot accepted")
	}
	if !compareDossiers(d, d).SameProcess {
		t.Fatal("same process rejected")
	}
	if compareDossiers(d, d).ReadBytes.Available {
		t.Fatal("missing I/O accepted")
	}
}
func TestUDP(t *testing.T) {
	if protocolState("udp", "07") == "CLOSE" {
		t.Fatal("TCP state applied to UDP")
	}
}
