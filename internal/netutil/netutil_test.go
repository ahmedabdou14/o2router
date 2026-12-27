package netutil

import (
	"net"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]bool{
		"localhost": true, "LocalHost": true, "127.0.0.1": true, "127.9.9.9": true,
		"::1": true, "::ffff:127.0.0.1": true,
		"10.0.0.1": false, "example.com": false, "localhost.example.com": false, "": false,
	} {
		if got := IsLoopbackHost(host); got != want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestParseClientCIDRs(t *testing.T) {
	t.Parallel()
	got, err := ParseClientCIDRs([]string{" 10.0.0.0/8 ", "2001:db8::/32", "0.0.0.0/0"}, false)
	if err != nil || len(got) != 3 || got[0].String() != "10.0.0.0/8" {
		t.Fatalf("valid ranges: %v %v", got, err)
	}
	for _, bad := range []string{"nope", "10.1.2.3/8", "::ffff:10.0.0.0/104"} {
		if _, err := ParseClientCIDRs([]string{bad}, false); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
	for _, catchAll := range []string{"0.0.0.0/0", "::/0"} {
		if _, err := ParseClientCIDRs([]string{catchAll}, true); err == nil {
			t.Errorf("%q with forbidCatchAll: expected error", catchAll)
		}
	}
}

func TestMatchPeer(t *testing.T) {
	t.Parallel()
	prefixes, err := ParseClientCIDRs([]string{"10.0.0.0/8", "127.0.0.1/32"}, true)
	if err != nil {
		t.Fatal(err)
	}
	if !MatchPeer(&net.TCPAddr{IP: net.ParseIP("10.1.2.3"), Port: 80}, prefixes) {
		t.Fatal("expected 10.1.2.3 matched")
	}
	if !MatchPeer(&net.TCPAddr{IP: net.ParseIP("::ffff:127.0.0.1"), Port: 80}, prefixes) {
		t.Fatal("expected IPv4-mapped loopback matched")
	}
	if MatchPeer(&net.TCPAddr{IP: net.ParseIP("192.168.1.1"), Port: 80}, prefixes) || MatchPeer(nil, prefixes) {
		t.Fatal("unexpected peer match")
	}
}
