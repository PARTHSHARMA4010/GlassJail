package approve

import (
	"context"
	"sync"
	"testing"
	"time"
)

func req(host string) Request { return Request{Host: host, Port: 443, Method: "CONNECT"} }

// waitPending blocks until the broker has n pending requests.
func waitPending(t *testing.T, b *Broker, n int) []Request {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		pend, unsub := b.Subscribe(func(Request) {}, func(Request, Answer, string) {})
		unsub()
		if len(pend) == n {
			return pend
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("never reached %d pending requests", n)
	return nil
}

func TestAskAnswered(t *testing.T) {
	b := NewBroker(time.Minute)
	type result struct {
		a   Answer
		by  string
		err error
	}
	res := make(chan result, 1)
	go func() {
		a, by, err := b.Ask(context.Background(), req("a.test"))
		res <- result{a, by, err}
	}()
	pend := waitPending(t, b, 1)
	if pend[0].Host != "a.test" || pend[0].ID == 0 || pend[0].Time.IsZero() {
		t.Fatalf("pending = %+v", pend[0])
	}
	if !b.Respond(pend[0].ID, Answer{Allow: true, Scope: ScopeOnce}) {
		t.Fatal("Respond returned false")
	}
	if r := <-res; r.err != nil || !r.a.Allow || r.by != ByUser || r.a.Reason() != "approved once" {
		t.Errorf("result = %+v", r)
	}
	if b.Respond(pend[0].ID, Answer{}) {
		t.Error("second Respond to the same request succeeded")
	}
	// "once" is not remembered: the next request asks again.
	go b.Ask(context.Background(), req("a.test"))
	waitPending(t, b, 1)
}

func TestSessionDecisionIsRemembered(t *testing.T) {
	b := NewBroker(time.Minute)
	done := make(chan Answer, 1)
	go func() { a, _, _ := b.Ask(context.Background(), req("a.test")); done <- a }()
	pend := waitPending(t, b, 1)
	b.Respond(pend[0].ID, Answer{Allow: false, Scope: ScopeSession})
	<-done

	a, by, err := b.Ask(context.Background(), req("a.test"))
	if err != nil || a.Allow || by != BySession || a.Reason() != "denied for this session" {
		t.Errorf("remembered answer = %+v, %q, %v", a, by, err)
	}
	// A different port is a different destination.
	other := req("a.test")
	other.Port = 8443
	go b.Ask(context.Background(), other)
	waitPending(t, b, 1)
}

func TestConcurrentRequestsShareOnePrompt(t *testing.T) {
	b := NewBroker(time.Minute)
	var wg sync.WaitGroup
	answers := make(chan Answer, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, _, _ := b.Ask(context.Background(), req("burst.test"))
			answers <- a
		}()
	}
	pend := waitPending(t, b, 1)
	time.Sleep(20 * time.Millisecond) // let the other askers join
	if got := waitPending(t, b, 1); len(got) != 1 {
		t.Fatalf("pending = %d, want a single shared prompt", len(got))
	}
	b.Respond(pend[0].ID, Answer{Allow: true, Scope: ScopeOnce})
	wg.Wait()
	close(answers)
	n := 0
	for a := range answers {
		n++
		if !a.Allow {
			t.Error("a joined request was denied")
		}
	}
	if n != 5 {
		t.Errorf("%d answers, want 5", n)
	}
}

func TestTimeoutDenies(t *testing.T) {
	b := NewBroker(30 * time.Millisecond)
	a, by, err := b.Ask(context.Background(), req("slow.test"))
	if err != nil || a.Allow || by != ByTimeout {
		t.Errorf("timeout result = %+v, %q, %v", a, by, err)
	}
	if got := waitPending(t, b, 0); len(got) != 0 {
		t.Error("timed-out request is still pending")
	}
}

// A caller that gives up takes its prompt with it. Leaving the prompt
// behind showed the user a question nobody was waiting for, and the next
// request for the same destination joined it and inherited what was left of
// its timer — so it could be refused "with no answer in time" a moment
// after appearing.
func TestContextCancelWithdrawsThePrompt(t *testing.T) {
	b := NewBroker(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	var withdrawn = make(chan string, 1)
	_, unsub := b.Subscribe(func(Request) {}, func(_ Request, _ Answer, by string) {
		select {
		case withdrawn <- by:
		default:
		}
	})
	defer unsub()

	go func() { _, _, err := b.Ask(ctx, req("a.test")); errc <- err }()
	waitPending(t, b, 1)
	cancel()
	if err := <-errc; err != context.Canceled {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if by := <-withdrawn; by != ByAbandoned {
		t.Errorf("watchers were told %q, want %q", by, ByAbandoned)
	}
	if got := waitPending(t, b, 0); len(got) != 0 {
		t.Errorf("%d requests still pending after the caller gave up", len(got))
	}
}

// Two callers share one prompt, so one of them giving up must not take the
// question away from the other.
func TestOneCallerLeavingKeepsThePromptForTheRest(t *testing.T) {
	b := NewBroker(time.Minute)
	stay := make(chan Answer, 1)
	go func() { a, _, _ := b.Ask(context.Background(), req("a.test")); stay <- a }()
	waitPending(t, b, 1)

	ctx, cancel := context.WithCancel(context.Background())
	leaving := make(chan error, 1)
	go func() { _, _, err := b.Ask(ctx, req("a.test")); leaving <- err }()
	// Let the second caller join the prompt before it gives up.
	for i := 0; i < 100; i++ {
		if b.waiting(Key{"a.test", 443}) == 2 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-leaving; err != context.Canceled {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	pend := waitPending(t, b, 1)
	if len(pend) != 1 {
		t.Fatalf("%d requests pending, want the one the first caller is waiting for", len(pend))
	}
	b.Respond(pend[0].ID, Answer{Allow: true, Scope: ScopeOnce})
	if a := <-stay; !a.Allow {
		t.Error("the caller that stayed did not get its answer")
	}
}

func TestSubscribersSeeRequestsAndResolutions(t *testing.T) {
	b := NewBroker(time.Minute)
	var mu sync.Mutex
	var events []string
	record := func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }

	pend, unsub := b.Subscribe(
		func(r Request) { record("request " + r.Host) },
		func(r Request, a Answer, by string) { record("resolved " + r.Host + " " + by) })
	if len(pend) != 0 {
		t.Fatalf("initial pending = %v", pend)
	}
	go b.Ask(context.Background(), req("a.test"))
	got := waitPending(t, b, 1)
	b.Respond(got[0].ID, Answer{Allow: true, Scope: ScopeOnce})
	unsub()
	go b.Ask(context.Background(), req("b.test")) // after unsubscribing: not recorded
	waitPending(t, b, 1)

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 2 || events[0] != "request a.test" || events[1] != "resolved a.test answered" {
		t.Errorf("events = %q", events)
	}
}

func TestLateSubscriberGetsPendingRequests(t *testing.T) {
	b := NewBroker(time.Minute)
	go b.Ask(context.Background(), req("first.test"))
	waitPending(t, b, 1)
	go b.Ask(context.Background(), req("second.test"))
	waitPending(t, b, 2)
	pend, unsub := b.Subscribe(func(Request) {}, func(Request, Answer, string) {})
	defer unsub()
	if len(pend) != 2 || pend[0].Host != "first.test" || pend[1].Host != "second.test" {
		t.Errorf("pending = %+v, want both in arrival order", pend)
	}
	if r, ok := b.Lookup(pend[1].ID); !ok || r.Host != "second.test" {
		t.Errorf("Lookup = %+v, %v", r, ok)
	}
}
