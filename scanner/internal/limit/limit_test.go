package limit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPrefix(t *testing.T) {
	for in, want := range map[string]string{
		"104.21.19.80":                   "104.21.19.0/24",
		"104.21.19.255":                  "104.21.19.0/24",
		"2606:4700:3032::ac43:b9a9":      "2606:4700:3032::/48",
		"2a03:2880:f012:100:face:b00c::": "2a03:2880:f012::/48",
		"example.com":                    "example.com",
	} {
		if got := Prefix(in); got != want {
			t.Errorf("Prefix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNilAllows(t *testing.T) {
	var l *Limiter
	if New(0, 4) != nil {
		t.Fatal("rate 0 should mean no limiter")
	}
	release, err := l.Wait(context.Background(), "1.2.3.4")
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestInterval(t *testing.T) {
	l := New(20, 10) // 50 ms apart
	start := time.Now()
	for range 5 {
		release, err := l.Wait(context.Background(), "10.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	if d := time.Since(start); d < 190*time.Millisecond {
		t.Errorf("5 starts in one /24 took %v, want at least 200 ms", d)
	}
	// Another /24 is not delayed by the first.
	start = time.Now()
	release, _ := l.Wait(context.Background(), "10.0.1.1")
	release()
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Errorf("first start in a new /24 waited %v", d)
	}
}

func TestMaxConc(t *testing.T) {
	l := New(1000, 2)
	var cur, peak atomic.Int64
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			release, err := l.Wait(context.Background(), "192.0.2.7")
			if err != nil {
				t.Error(err)
				return
			}
			n := cur.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(20 * time.Millisecond)
			cur.Add(-1)
			release()
		})
	}
	wg.Wait()
	if p := peak.Load(); p != 2 {
		t.Errorf("peak concurrency %d, want 2", p)
	}
	if len(l.m) != 0 {
		t.Errorf("%d idle prefixes kept", len(l.m))
	}
}

func TestContext(t *testing.T) {
	l := New(1, 1)
	release, _ := l.Wait(context.Background(), "192.0.2.1")
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := l.Wait(ctx, "192.0.2.1"); err == nil {
		t.Error("Wait on a busy prefix should return when the context ends")
	}
}

func TestChain(t *testing.T) {
	// Per address 20/s, per prefix 1000/s: two addresses in one /24 do not
	// slow each other down, the same address does.
	c := Chain{NewPerAddress(20, 1), New(1000, 10), nil}
	if !c.Active() || (Chain{nil, nil}).Active() {
		t.Fatal("Active is wrong")
	}
	start := time.Now()
	for _, a := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		release, err := c.Wait(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		release()
	}
	if d := time.Since(start); d > 20*time.Millisecond {
		t.Errorf("three addresses waited %v", d)
	}
	start = time.Now()
	for range 3 {
		release, _ := c.Wait(context.Background(), "10.0.0.9")
		release()
	}
	if d := time.Since(start); d < 90*time.Millisecond {
		t.Errorf("three starts on one address took %v, want at least 100 ms", d)
	}
}
