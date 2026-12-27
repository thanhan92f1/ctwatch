package ctwatch

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeLog emulates the get-sth and get-entries endpoints of an RFC 6962
// log. It returns at most maxBatch entries per request, like real logs.
type fakeLog struct {
	leaves   [][]byte
	maxBatch int
	calls    atomic.Int32
}

func (l *fakeLog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.calls.Add(1)
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, "/ct/v1/get-sth"):
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tree_size": len(l.leaves), "timestamp": 1767225600000,
			"sha256_root_hash": "AAAA", "tree_head_signature": "AAAA",
		})
	case strings.HasSuffix(r.URL.Path, "/ct/v1/get-entries"):
		start, err1 := strconv.Atoi(r.URL.Query().Get("start"))
		end, err2 := strconv.Atoi(r.URL.Query().Get("end"))
		if err1 != nil || err2 != nil || start < 0 || end < start || start >= len(l.leaves) {
			http.Error(w, `{"error":"bad range"}`, http.StatusBadRequest)
			return
		}
		end = min(end, len(l.leaves)-1, start+l.maxBatch-1)
		type entry struct {
			LeafInput []byte `json:"leaf_input"`
			ExtraData []byte `json:"extra_data"`
		}
		var entries []entry
		for i := start; i <= end; i++ {
			entries = append(entries, entry{LeafInput: l.leaves[i], ExtraData: []byte{}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": entries})
	default:
		http.NotFound(w, r)
	}
}

func TestParseLeafX509AndPrecert(t *testing.T) {
	ca := newTestCA(t)
	nb := time.Now().Truncate(time.Second)
	cert := ca.issue(t, 77, "shop.example.com", []string{"shop.example.com"}, nb, nb.Add(time.Hour))
	ts := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	leaf, err := ParseLeaf(x509Leaf(ts, cert.Raw))
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Precert || !leaf.Timestamp.Equal(ts) || leaf.Certificate.Subject.CommonName != "shop.example.com" {
		t.Errorf("x509 leaf = %+v", leaf)
	}

	leaf, err = ParseLeaf(precertLeaf(ts, cert.RawTBSCertificate))
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.Precert {
		t.Error("precert flag not set")
	}
	got := CertFromX509(leaf.Certificate)
	if got.Key != "4d" || got.DNSNames[0] != "shop.example.com" || !got.NotBefore.Equal(nb.UTC()) {
		t.Errorf("precert = %+v", got)
	}
}

func TestParseLeafErrors(t *testing.T) {
	ca := newTestCA(t)
	cert := ca.issue(t, 1, "a.example.com", nil, time.Now(), time.Now().Add(time.Hour))
	good := x509Leaf(time.Now(), cert.Raw)
	cases := map[string][]byte{
		"empty":          nil,
		"truncated":      good[:len(good)-10],
		"trailing data":  append(append([]byte{}, good...), 0x01),
		"bad version":    append([]byte{1}, good[1:]...),
		"bad leaf type":  append([]byte{0, 1}, good[2:]...),
		"unknown entry":  merkleLeaf(time.Now(), 7, nil),
		"not a cert":     x509Leaf(time.Now(), []byte{0x30, 0x03, 0x02, 0x01, 0x01}),
		"precert junk":   precertLeaf(time.Now(), []byte{0x30, 0x00}),
		"precert extra":  precertLeaf(time.Now(), append(append([]byte{}, cert.RawTBSCertificate...), 0x00)),
		"short precert":  merkleLeaf(time.Now(), 1, make([]byte, 20)),
		"huge length":    merkleLeaf(time.Now(), 0, []byte{0xff, 0xff, 0xff, 0x01}),
		"missing ext":    x509Leaf(time.Now(), cert.Raw)[:len(good)-2],
		"bad ext length": append(x509Leaf(time.Now(), cert.Raw)[:len(good)-2], 0x00, 0x05),
	}
	for name, data := range cases {
		if _, err := ParseLeaf(data); err == nil {
			t.Errorf("%s: ParseLeaf succeeded", name)
		}
	}
}

func newTestLog(t *testing.T, l *fakeLog) *LogClient {
	t.Helper()
	srv := httptest.NewServer(l)
	t.Cleanup(srv.Close)
	rec := &sleepRecorder{}
	return &LogClient{URL: srv.URL + "/logs/test2026/", Client: srv.Client(), BatchSize: 10, sleep: rec.sleep}
}

func TestLogScan(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	l := &fakeLog{maxBatch: 3}
	for i := 0; i < 8; i++ {
		c := ca.issue(t, int64(100+i), "", []string{"host" + strconv.Itoa(i) + ".example.com"}, now, now.Add(time.Hour))
		if i%2 == 0 {
			l.leaves = append(l.leaves, x509Leaf(now, c.Raw))
		} else {
			l.leaves = append(l.leaves, precertLeaf(now, c.RawTBSCertificate))
		}
	}
	l.leaves[5] = []byte{0, 0, 1} // unparseable entry

	client := newTestLog(t, l)
	sth, err := client.GetSTH(context.Background())
	if err != nil || sth.TreeSize != 8 {
		t.Fatalf("GetSTH = %+v, %v", sth, err)
	}

	var seen []uint64
	parseErrors := 0
	next, err := client.Scan(context.Background(), 2, 8, func(index uint64, leaf *Leaf, err error) error {
		if err != nil {
			parseErrors++
			return nil
		}
		seen = append(seen, index)
		want := "host" + strconv.FormatUint(index, 10) + ".example.com"
		if leaf.Certificate.DNSNames[0] != want {
			t.Errorf("entry %d has %v", index, leaf.Certificate.DNSNames)
		}
		if leaf.Precert != (index%2 == 1) {
			t.Errorf("entry %d precert = %v", index, leaf.Precert)
		}
		return nil
	})
	if err != nil || next != 8 {
		t.Fatalf("Scan = %d, %v", next, err)
	}
	if len(seen) != 5 || parseErrors != 1 {
		t.Errorf("seen %v, parse errors %d", seen, parseErrors)
	}
}

func TestLogScanStopsOnCallbackError(t *testing.T) {
	ca := newTestCA(t)
	now := time.Now()
	l := &fakeLog{maxBatch: 100}
	for i := 0; i < 4; i++ {
		c := ca.issue(t, int64(i+1), "", []string{"a.example.com"}, now, now.Add(time.Hour))
		l.leaves = append(l.leaves, x509Leaf(now, c.Raw))
	}
	client := newTestLog(t, l)
	stop := errors.New("stop")
	next, err := client.Scan(context.Background(), 0, 4, func(index uint64, _ *Leaf, _ error) error {
		if index == 2 {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || next != 2 {
		t.Fatalf("Scan = %d, %v", next, err)
	}
}

func TestLogGetEntriesErrors(t *testing.T) {
	l := &fakeLog{maxBatch: 10}
	client := newTestLog(t, l)
	if _, err := client.GetEntries(context.Background(), 5, 4); err == nil {
		t.Error("inverted range accepted")
	}
	// Empty log: the fake answers 400, which must not be retried.
	before := l.calls.Load()
	if _, err := client.GetEntries(context.Background(), 0, 0); err == nil {
		t.Error("expected an error for a range beyond the tree")
	}
	if calls := l.calls.Load() - before; calls != 1 {
		t.Errorf("400 was retried: %d calls", calls)
	}
}

func TestLogRejectsOversizedBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"entries":[{"leaf_input":"AA==","extra_data":""},{"leaf_input":"AA==","extra_data":""}]}`))
	}))
	defer srv.Close()
	client := &LogClient{URL: srv.URL, Client: srv.Client()}
	if _, err := client.GetEntries(context.Background(), 0, 0); err == nil || !strings.Contains(err.Error(), "returned 2 entries") {
		t.Fatalf("err = %v", err)
	}
}

func FuzzParseLeaf(f *testing.F) {
	ca := newTestCA(f)
	c := ca.issue(f, 9, "f.example.com", []string{"f.example.com"}, time.Now(), time.Now().Add(time.Hour))
	f.Add(x509Leaf(time.Now(), c.Raw))
	f.Add(precertLeaf(time.Now(), c.RawTBSCertificate))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		leaf, err := ParseLeaf(data)
		if err == nil && leaf.Certificate == nil {
			t.Fatal("nil certificate without error")
		}
	})
}
