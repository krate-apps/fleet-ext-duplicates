package main

import (
	"fmt"
	"strings"
)

const (
	kindInfohash    = "infohash"
	kindFingerprint = "fingerprint"
	primaryClientID = "local-rtorrent"
)

type torrentRow struct {
	Hash      string
	Name      string
	SizeBytes int64
	Complete  bool
	Directory string
	ClientID  string
}

type clientRef struct {
	ClientID  string `json:"clientId"`
	Name      string `json:"name"`
	Directory string `json:"directory,omitempty"`
	Complete  bool   `json:"complete"`
}

type dupeGroup struct {
	Kind        string
	Hash        string
	Fingerprint string
	Clients     []clientRef
	Paths       []string
}

type pairAdvice struct {
	HardlinkOK  bool
	CrossDevice bool
	From        string
	To          string
}

// groupByInfohash returns groups with at least two rows sharing a hash.
func groupByInfohash(rows []torrentRow) []dupeGroup {
	byHash := map[string][]torrentRow{}
	order := []string{}
	for _, r := range rows {
		h := strings.ToUpper(strings.TrimSpace(r.Hash))
		if h == "" {
			continue
		}
		if _, ok := byHash[h]; !ok {
			order = append(order, h)
		}
		byHash[h] = append(byHash[h], r)
	}
	out := make([]dupeGroup, 0)
	for _, h := range order {
		list := byHash[h]
		if len(list) < 2 {
			continue
		}
		out = append(out, rowsToGroup(kindInfohash, h, "", list))
	}
	return out
}

func rowsToGroup(kind, hash, fp string, list []torrentRow) dupeGroup {
	g := dupeGroup{Kind: kind, Hash: hash, Fingerprint: fp}
	seenPath := map[string]struct{}{}
	for _, r := range list {
		cid := strings.TrimSpace(r.ClientID)
		if cid == "" {
			cid = primaryClientID
		}
		g.Clients = append(g.Clients, clientRef{
			ClientID: cid, Name: r.Name, Directory: r.Directory, Complete: r.Complete,
		})
		dir := strings.TrimSpace(r.Directory)
		if dir == "" {
			continue
		}
		if _, ok := seenPath[dir]; ok {
			continue
		}
		seenPath[dir] = struct{}{}
		g.Paths = append(g.Paths, dir)
	}
	return g
}

// pickHardlinkPair chooses source/dest directories; prefer completed primary as source.
func pickHardlinkPair(clients []clientRef, paths []string) (from, to string) {
	if len(paths) < 2 {
		return "", ""
	}
	pathSet := map[string]clientRef{}
	for _, c := range clients {
		d := strings.TrimSpace(c.Directory)
		if d != "" {
			pathSet[d] = c
		}
	}
	var primaryComplete string
	for _, p := range paths {
		c, ok := pathSet[p]
		if !ok {
			continue
		}
		if (c.ClientID == primaryClientID || c.ClientID == "") && c.Complete {
			primaryComplete = p
			break
		}
	}
	from = paths[0]
	to = paths[1]
	if primaryComplete != "" {
		from = primaryComplete
		for _, p := range paths {
			if p != from {
				to = p
				break
			}
		}
	}
	return from, to
}

func advisePair(from, to string, fromDev, toDev uint64, fromOK, toOK bool) pairAdvice {
	if !fromOK || !toOK || from == "" || to == "" || from == to {
		return pairAdvice{}
	}
	if fromDev == toDev {
		return pairAdvice{HardlinkOK: true, From: from, To: to}
	}
	return pairAdvice{CrossDevice: true, From: from, To: to}
}

func validateHardlinkApply(from, to string, confirm bool) error {
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if from == "" || to == "" {
		return fmt.Errorf("from and to required")
	}
	if from == to {
		return fmt.Errorf("from and to must differ")
	}
	if !confirm {
		return fmt.Errorf("hardlink requires confirm:true")
	}
	return nil
}

// singlesNotInHashDupes returns torrents whose hash is not already in an infohash dupe group.
func singlesNotInHashDupes(rows []torrentRow, hashDupes []dupeGroup) []torrentRow {
	busy := map[string]struct{}{}
	for _, g := range hashDupes {
		busy[strings.ToUpper(g.Hash)] = struct{}{}
	}
	out := make([]torrentRow, 0)
	for _, r := range rows {
		h := strings.ToUpper(strings.TrimSpace(r.Hash))
		if _, ok := busy[h]; ok {
			continue
		}
		if strings.TrimSpace(r.Directory) == "" || r.SizeBytes <= 0 {
			continue
		}
		out = append(out, r)
	}
	return out
}

// groupByFingerprint groups rows that share size+digest (at least two).
func groupByFingerprint(rows []torrentRow, digests map[string]string) []dupeGroup {
	type key struct {
		size int64
		dig  string
	}
	buckets := map[key][]torrentRow{}
	order := []key{}
	for _, r := range rows {
		d := digests[r.ClientID+":"+strings.ToUpper(r.Hash)]
		if d == "" {
			d = digests[strings.TrimSpace(r.Directory)]
		}
		if d == "" {
			continue
		}
		k := key{size: r.SizeBytes, dig: d}
		if _, ok := buckets[k]; !ok {
			order = append(order, k)
		}
		buckets[k] = append(buckets[k], r)
	}
	out := make([]dupeGroup, 0)
	for _, k := range order {
		list := buckets[k]
		if len(list) < 2 {
			continue
		}
		hash := strings.ToUpper(list[0].Hash)
		out = append(out, rowsToGroup(kindFingerprint, hash, k.dig, list))
	}
	return out
}
