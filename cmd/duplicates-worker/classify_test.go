package main

import "testing"

func TestGroupByInfohash(t *testing.T) {
	rows := []torrentRow{
		{Hash: "aaa", Name: "a", ClientID: "local-rtorrent", Directory: "/a", Complete: true},
		{Hash: "AAA", Name: "a2", ClientID: "gw-1", Directory: "/b"},
		{Hash: "bbb", Name: "solo", ClientID: "local-rtorrent", Directory: "/c"},
	}
	g := groupByInfohash(rows)
	if len(g) != 1 || g[0].Hash != "AAA" || len(g[0].Clients) != 2 {
		t.Fatalf("%#v", g)
	}
	from, to := pickHardlinkPair(g[0].Clients, g[0].Paths)
	if from != "/a" || to != "/b" {
		t.Fatalf("from=%s to=%s", from, to)
	}
}

func TestAdvisePair(t *testing.T) {
	same := advisePair("/a", "/b", 1, 1, true, true)
	if !same.HardlinkOK || same.CrossDevice {
		t.Fatalf("%#v", same)
	}
	cross := advisePair("/a", "/b", 1, 2, true, true)
	if !cross.CrossDevice || cross.HardlinkOK {
		t.Fatalf("%#v", cross)
	}
}

func TestValidateHardlinkApply(t *testing.T) {
	if err := validateHardlinkApply("/a", "/b", false); err == nil {
		t.Fatal("expected confirm")
	}
	if err := validateHardlinkApply("/a", "/b", true); err != nil {
		t.Fatal(err)
	}
	if err := validateHardlinkApply("/a", "/a", true); err == nil {
		t.Fatal("expected differ")
	}
}

func TestGroupByFingerprint(t *testing.T) {
	rows := []torrentRow{
		{Hash: "111", SizeBytes: 10, Directory: "/x", ClientID: "a"},
		{Hash: "222", SizeBytes: 10, Directory: "/y", ClientID: "b"},
		{Hash: "333", SizeBytes: 11, Directory: "/z", ClientID: "c"},
	}
	digests := map[string]string{"/x": "dead", "/y": "dead", "/z": "beef"}
	g := groupByFingerprint(rows, digests)
	if len(g) != 1 || g[0].Kind != kindFingerprint || len(g[0].Clients) != 2 {
		t.Fatalf("%#v", g)
	}
}
