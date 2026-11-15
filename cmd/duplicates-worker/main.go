package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
	ID      any             `json:"id"`
}

type settings struct {
	Enabled            bool `json:"enabled"`
	IntervalSec        int  `json:"intervalSec"`
	FingerprintEnabled bool `json:"fingerprintEnabled"`
	FingerprintBytes   int  `json:"fingerprintBytes"`
}

type reportEntry struct {
	Time        string      `json:"time"`
	Kind        string      `json:"kind"`
	Hash        string      `json:"hash,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	Clients     []clientRef `json:"clients"`
	HardlinkOK  bool        `json:"hardlinkOk"`
	CrossDevice bool        `json:"crossDevice"`
	From        string      `json:"from,omitempty"`
	To          string      `json:"to,omitempty"`
}

type hostReply struct {
	result json.RawMessage
	err    string
}

var (
	mu       sync.Mutex
	nextHost = int64(1)
	pending  = map[int64]chan hostReply{}
	outMu    sync.Mutex
)

const reportLimit = 200

func main() {
	go loopScan()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for in.Scan() {
		line := append([]byte(nil), in.Bytes()...)
		if len(line) == 0 {
			continue
		}
		var probe map[string]json.RawMessage
		if err := json.Unmarshal(line, &probe); err != nil {
			continue
		}
		if _, hasMethod := probe["method"]; !hasMethod {
			var resp struct {
				ID     any             `json:"id"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(line, &resp); err != nil {
				continue
			}
			idNum, ok := asInt64(resp.ID)
			if !ok {
				continue
			}
			mu.Lock()
			ch := pending[idNum]
			delete(pending, idNum)
			mu.Unlock()
			if ch == nil {
				continue
			}
			msg := ""
			if resp.Error != nil {
				msg = resp.Error.Message
			}
			ch <- hostReply{result: resp.Result, err: msg}
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		go handleRequest(req)
	}
}

func handleRequest(req request) {
	switch req.Method {
	case "fleet.handshake", "fleet.ping", "ext.activate", "ext.deactivate", "ext.health", "ext.upgrade":
		reply(req.ID, map[string]any{"ok": true})
	case "fleet.shutdown":
		reply(req.ID, map[string]any{"ok": true})
		os.Exit(0)
	case "ext.duplicates.getSettings":
		st, err := loadSettings()
		if err != nil {
			replyErr(req.ID, err.Error())
			return
		}
		reply(req.ID, publicSettings(st))
	case "ext.duplicates.saveSettings":
		handleSave(req.ID, req.Params)
	case "ext.duplicates.scan":
		res, err := scanOnce()
		if err != nil {
			replyErr(req.ID, err.Error())
			return
		}
		reply(req.ID, res)
	case "ext.duplicates.listReport":
		list, err := loadReport()
		if err != nil {
			replyErr(req.ID, err.Error())
			return
		}
		reply(req.ID, map[string]any{"entries": list})
	case "ext.duplicates.clearReport":
		if err := saveReport(nil); err != nil {
			replyErr(req.ID, err.Error())
			return
		}
		reply(req.ID, map[string]any{"ok": true})
	case "ext.duplicates.applyHardlink":
		handleApply(req.ID, req.Params)
	default:
		replyErr(req.ID, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func handleSave(id any, params json.RawMessage) {
	var p settings
	if err := json.Unmarshal(params, &p); err != nil {
		replyErr(id, "invalid settings")
		return
	}
	st := normalizeSettings(p)
	if err := saveSettings(&st); err != nil {
		replyErr(id, err.Error())
		return
	}
	reply(id, publicSettings(st))
}

func handleApply(id any, params json.RawMessage) {
	var p struct {
		From    string `json:"from"`
		To      string `json:"to"`
		Confirm bool   `json:"confirm"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		replyErr(id, "invalid params")
		return
	}
	if err := validateHardlinkApply(p.From, p.To, p.Confirm); err != nil {
		replyErr(id, err.Error())
		return
	}
	if _, err := hostCall("fleet.files.hardlink", map[string]any{"from": p.From, "to": p.To}); err != nil {
		replyErr(id, err.Error())
		return
	}
	reply(id, map[string]any{"ok": true, "from": p.From, "to": p.To})
}

func publicSettings(st settings) map[string]any {
	return map[string]any{
		"enabled":            st.Enabled,
		"intervalSec":        st.IntervalSec,
		"fingerprintEnabled": st.FingerprintEnabled,
		"fingerprintBytes":   st.FingerprintBytes,
	}
}

func normalizeSettings(p settings) settings {
	if p.IntervalSec < 30 || p.IntervalSec > 86400 {
		p.IntervalSec = 120
	}
	if p.FingerprintBytes < 4096 || p.FingerprintBytes > 262144 {
		p.FingerprintBytes = 65536
	}
	return p
}

func loopScan() {
	time.Sleep(3 * time.Second)
	for {
		st, err := loadSettings()
		interval := 120
		if err == nil && st.IntervalSec > 0 {
			interval = st.IntervalSec
		}
		if err == nil && st.Enabled {
			_, _ = scanOnce()
		}
		time.Sleep(time.Duration(interval) * time.Second)
	}
}

func scanOnce() (map[string]any, error) {
	st, err := loadSettings()
	if err != nil {
		return nil, err
	}
	raw, err := hostCall("fleet.torrents.list", map[string]any{"allClients": true})
	if err != nil {
		return nil, err
	}
	var wrap struct {
		Torrents []struct {
			Hash      string `json:"hash"`
			Name      string `json:"name"`
			SizeBytes int64  `json:"sizeBytes"`
			Complete  bool   `json:"complete"`
			Directory string `json:"directory"`
			ClientID  string `json:"clientId"`
		} `json:"torrents"`
	}
	_ = json.Unmarshal(raw, &wrap)
	rows := make([]torrentRow, 0, len(wrap.Torrents))
	for _, t := range wrap.Torrents {
		rows = append(rows, torrentRow{
			Hash: t.Hash, Name: t.Name, SizeBytes: t.SizeBytes, Complete: t.Complete,
			Directory: t.Directory, ClientID: t.ClientID,
		})
	}

	groups := groupByInfohash(rows)
	if st.FingerprintEnabled {
		singles := singlesNotInHashDupes(rows, groups)
		digests := map[string]string{}
		cache, _ := loadFPCache()
		for _, r := range singles {
			path := resolveDataPath(r.Directory)
			if path == "" {
				continue
			}
			key := path
			cacheKey := fmt.Sprintf("%s|%d|%d", path, r.SizeBytes, st.FingerprintBytes)
			if dig, ok := cache[cacheKey]; ok {
				digests[key] = dig
				digests[r.ClientID+":"+strings.ToUpper(r.Hash)] = dig
				continue
			}
			fpRaw, err := hostCall("fleet.files.fingerprint", map[string]any{
				"path": path, "nBytes": st.FingerprintBytes,
			})
			if err != nil {
				continue
			}
			var fp struct {
				SHA256 string `json:"sha256"`
			}
			_ = json.Unmarshal(fpRaw, &fp)
			if fp.SHA256 == "" {
				continue
			}
			digests[key] = fp.SHA256
			digests[r.ClientID+":"+strings.ToUpper(r.Hash)] = fp.SHA256
			cache[cacheKey] = fp.SHA256
		}
		_ = saveFPCache(cache)
		groups = append(groups, groupByFingerprint(singles, digests)...)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	entries := make([]reportEntry, 0, len(groups))
	for _, g := range groups {
		e := reportEntry{
			Time: now, Kind: g.Kind, Hash: g.Hash, Fingerprint: g.Fingerprint, Clients: g.Clients,
		}
		from, to := pickHardlinkPair(g.Clients, g.Paths)
		if from != "" && to != "" {
			fromDev, fromOK := statDevice(from)
			toDev, toOK := statDevice(to)
			adv := advisePair(from, to, fromDev, toDev, fromOK, toOK)
			e.HardlinkOK = adv.HardlinkOK
			e.CrossDevice = adv.CrossDevice
			e.From = adv.From
			e.To = adv.To
		}
		entries = append(entries, e)
	}
	if err := saveReport(entries); err != nil {
		return nil, err
	}
	byKind := map[string]int{}
	for _, e := range entries {
		byKind[e.Kind]++
	}
	return map[string]any{"count": len(entries), "byKind": byKind, "entries": entries}, nil
}

func resolveDataPath(dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return ""
	}
	// Prefer the directory itself for fingerprint when it is a file-like leaf;
	// if list shows a single file child, use that path.
	raw, err := hostCall("fleet.files.list", map[string]any{"path": dir})
	if err != nil {
		// May be a file path already.
		return dir
	}
	var listed struct {
		Entries []struct {
			Name  string `json:"name"`
			Path  string `json:"path"`
			IsDir bool   `json:"isDir"`
		} `json:"entries"`
	}
	_ = json.Unmarshal(raw, &listed)
	files := make([]string, 0)
	for _, e := range listed.Entries {
		if e.IsDir {
			continue
		}
		p := strings.TrimSpace(e.Path)
		if p == "" {
			p = filepath.Join(dir, e.Name)
		}
		files = append(files, p)
	}
	if len(files) == 1 {
		return files[0]
	}
	if len(files) == 0 {
		return dir
	}
	// Multi-file torrent: fingerprint largest-looking name lexicographically first for stability.
	best := files[0]
	for _, p := range files[1:] {
		if filepath.Base(p) < filepath.Base(best) {
			best = p
		}
	}
	return best
}

func statDevice(path string) (uint64, bool) {
	raw, err := hostCall("fleet.files.stat", map[string]any{"path": path})
	if err != nil {
		return 0, false
	}
	var st struct {
		Device uint64 `json:"device"`
		IsDir  bool   `json:"isDir"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return 0, false
	}
	return st.Device, true
}

func loadSettings() (settings, error) {
	raw, err := hostCall("fleet.storage.get", map[string]any{"key": "settings"})
	if err != nil {
		return settings{}, err
	}
	st := settings{IntervalSec: 120, FingerprintBytes: 65536}
	if string(raw) == "null" || len(raw) == 0 {
		return st, nil
	}
	_ = json.Unmarshal(raw, &st)
	return normalizeSettings(st), nil
}

func saveSettings(st *settings) error {
	_, err := hostCall("fleet.storage.put", map[string]any{"key": "settings", "value": publicSettings(*st)})
	return err
}

func loadReport() ([]reportEntry, error) {
	raw, err := hostCall("fleet.storage.get", map[string]any{"key": "report"})
	if err != nil {
		return nil, err
	}
	if string(raw) == "null" || len(raw) == 0 {
		return []reportEntry{}, nil
	}
	var list []reportEntry
	_ = json.Unmarshal(raw, &list)
	return list, nil
}

func saveReport(list []reportEntry) error {
	if list == nil {
		list = []reportEntry{}
	}
	if len(list) > reportLimit {
		list = list[:reportLimit]
	}
	_, err := hostCall("fleet.storage.put", map[string]any{"key": "report", "value": list})
	return err
}

func loadFPCache() (map[string]string, error) {
	raw, err := hostCall("fleet.storage.get", map[string]any{"key": "fpCache"})
	if err != nil {
		return map[string]string{}, err
	}
	out := map[string]string{}
	if string(raw) == "null" || len(raw) == 0 {
		return out, nil
	}
	_ = json.Unmarshal(raw, &out)
	if out == nil {
		out = map[string]string{}
	}
	return out, nil
}

func saveFPCache(m map[string]string) error {
	if m == nil {
		m = map[string]string{}
	}
	if len(m) > 500 {
		// Drop arbitrary extras by rebuilding first 500 keys.
		n := map[string]string{}
		i := 0
		for k, v := range m {
			if i >= 500 {
				break
			}
			n[k] = v
			i++
		}
		m = n
	}
	_, err := hostCall("fleet.storage.put", map[string]any{"key": "fpCache", "value": m})
	return err
}

func hostCall(method string, params any) (json.RawMessage, error) {
	ch := make(chan hostReply, 1)
	mu.Lock()
	id := nextHost
	nextHost++
	pending[id] = ch
	mu.Unlock()
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": params, "id": id})
	if err != nil {
		mu.Lock()
		delete(pending, id)
		mu.Unlock()
		return nil, err
	}
	outMu.Lock()
	fmt.Fprintf(os.Stdout, "%s\n", b)
	outMu.Unlock()
	select {
	case reply := <-ch:
		if reply.err != "" {
			return nil, fmt.Errorf("%s", reply.err)
		}
		if len(reply.result) == 0 {
			return json.RawMessage("null"), nil
		}
		return reply.result, nil
	case <-time.After(60 * time.Second):
		mu.Lock()
		delete(pending, id)
		mu.Unlock()
		return nil, fmt.Errorf("host call timeout")
	}
}

func reply(id any, result any) {
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "result": result, "id": id})
	outMu.Lock()
	fmt.Fprintf(os.Stdout, "%s\n", b)
	outMu.Unlock()
}

func replyErr(id any, msg string) {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"error":   map[string]any{"code": -32000, "message": msg},
		"id":      id,
	})
	outMu.Lock()
	fmt.Fprintf(os.Stdout, "%s\n", b)
	outMu.Unlock()
}

func asInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}
