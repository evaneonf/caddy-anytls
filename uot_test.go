package anytls

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// noIPv6 fails every IPv6 write as a host without an IPv6 route does.
type noIPv6 struct{ *packetConnAdapter }

func (c noIPv6) WritePacket(p []byte, destination M.Socksaddr) error {
	if destination.Addr.Is6() {
		return &net.OpError{Op: "write", Net: "udp", Err: syscall.EHOSTUNREACH}
	}
	return c.packetConnAdapter.WritePacket(p, destination)
}

// One unreachable target in a UDP-over-TCP tunnel drops that packet only:
// an IPv4 target sent to before or after it still answers. The drop is
// logged at debug, once for the target however many packets it is sent.
func TestUDPOverTCPSurvivesUnreachableTarget(t *testing.T) {
	serverPacketConn, handlerPacketConn := newPacketPipe()
	defer closeTest(serverPacketConn)
	defer closeTest(handlerPacketConn)
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, addr, err := serverPacketConn.ReadFrom(buffer)
			if err != nil {
				return
			}
			_, _ = serverPacketConn.WriteTo(buffer[:n], addr)
		}
	}()

	wrapper := newTestWrapper(t, []User{{Name: "alice", Password: "secret", Enabled: true}})
	core, logs := observer.New(zapcore.DebugLevel)
	wrapper.logger = zap.New(core)
	wrapper.defaultSelection = outboundSelection{outbound: &testOutbound{
		open: func(ctx context.Context) (PacketConn, error) {
			return noIPv6{&packetConnAdapter{PacketConn: handlerPacketConn}}, nil
		},
	}, name: "test"}
	base := newChanListener()
	defer closeTest(base)
	go acceptLoop(wrapper.WrapListener(base))
	client := newTestAnyTLSClient(t, base, "secret")
	uotClient := &uot.Client{Dialer: anyTLSTestDialer{client: client}, Version: uot.Version}

	v4 := M.ParseSocksaddr("1.1.1.1:3478")
	v6 := M.ParseSocksaddr("[2001:4860:4864:5:8000::1]:19302")
	pc, err := uotClient.ListenPacket(context.Background(), v4)
	if err != nil {
		t.Fatalf("ListenPacket() error = %v", err)
	}
	defer closeTest(pc)

	for _, step := range []struct {
		to   M.Socksaddr
		data string
	}{{v4, "first"}, {v6, "lost"}, {v6, "lost again"}, {v4, "second"}} {
		if _, err := pc.WriteTo([]byte(step.data), step.to.UDPAddr()); err != nil {
			t.Fatalf("WriteTo(%s) error = %v", step.to, err)
		}
	}
	got := map[string]bool{}
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buffer := make([]byte, 2048)
	for len(got) < 2 {
		n, _, err := pc.ReadFrom(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("tunnel ended after the unreachable target, with %v answered: %v", got, err)
			}
			t.Fatalf("answers for %v only: %v", got, err)
		}
		got[string(buffer[:n])] = true
	}
	if !got["first"] || !got["second"] {
		t.Fatalf("answers = %v, want first and second", got)
	}

	// The relay sends in order: both drops came before the second answer.
	drops := logs.FilterMessage("udp packet dropped").All()
	if len(drops) != 1 {
		t.Fatalf("%d drop entries for two packets to one target, want 1", len(drops))
	}
	fields := drops[0].ContextMap()
	if fields["destination"] != v6.String() || fields["outcome"] != "dropped" || fields["error"] == nil {
		t.Fatalf("drop entry fields = %v", fields)
	}
}

// testClock is a clock the test moves, telling on called each time it is read.
type testClock struct {
	mu     sync.Mutex
	now    time.Time
	called chan struct{}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	now := c.now
	c.mu.Unlock()
	c.called <- struct{}{}
	return now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// await waits for the relay to have read the clock n times: for n failed sends.
func (c *testClock) await(t *testing.T, n int) {
	t.Helper()
	for range n {
		select {
		case <-c.called:
		case <-time.After(3 * time.Second):
			t.Fatal("a failed send was not counted")
		}
	}
}

// A tunnel whose every packet fails to send for 30 s ends, so its client
// connects again and gets an outbound that may work; one whose packets go
// out between failures, as a client mixing IPv4 and IPv6 targets on an
// IPv4-only host does, is not ended however long the failures go on. The
// end is logged as a warning. Without it, a broken outbound that neither
// closes nor fails its reads held a client that never stops sending in a
// tunnel that drops every packet.
func TestUDPOverTCPEndsWhenEverySendFails(t *testing.T) {
	clock := &testClock{now: time.Unix(1e9, 0), called: make(chan struct{}, 64)}
	core, logs := observer.New(zapcore.InfoLevel)
	open, _ := echoTunnels(t, zap.New(core), uotTiming{now: clock.Now})

	// IPv6 failing on and on, with IPv4 going out in between: kept.
	mixed := open()
	send(t, mixed, testV6, 3)
	clock.await(t, 3)
	send(t, mixed, testV4, 1)
	if err := answered(mixed); err != nil {
		t.Fatalf("IPv4 after failed IPv6: %v", err)
	}
	clock.advance(time.Minute)
	send(t, mixed, testV6, 3)
	clock.await(t, 3)
	send(t, mixed, testV4, 1)
	if err := answered(mixed); err != nil {
		t.Fatalf("a tunnel whose IPv4 packets went out was ended: %v", err)
	}

	// Nothing but failures, for 30 s: ended.
	failing := open()
	send(t, failing, testV6, 3)
	clock.await(t, 3)
	clock.advance(29 * time.Second)
	send(t, failing, testV6, 1)
	clock.await(t, 1)
	clock.advance(time.Second)
	send(t, failing, testV6, 1)
	clock.await(t, 1)
	// The relay logs the end as it ends the tunnel. The client's own read
	// tells nothing here: the test's AnyTLS client closes a stream left
	// unanswered for 2 s, ended or not.
	deadline := time.Now().Add(3 * time.Second)
	for logs.FilterMessage("udp over tcp ended: outbound failing").Len() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("a tunnel failing every send for 30 s was not ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ends := logs.FilterMessage("udp over tcp ended: outbound failing").All()
	if len(ends) != 1 || ends[0].Level != zapcore.WarnLevel || ends[0].ContextMap()["reason"] != "outbound_failing" {
		t.Fatalf("ends logged = %v, want one warning", ends)
	}
}

var (
	testV4 = M.ParseSocksaddr("1.1.1.1:3478").UDPAddr()
	testV6 = M.ParseSocksaddr("[2001:4860:4864:5:8000::1]:19302").UDPAddr()
)

// echoTunnels starts a server whose outbound answers each IPv4 packet with
// the same bytes and fails each IPv6 one, a new outbound for each tunnel, and
// returns how to open a tunnel to it. A value on push has the outbound of an
// open tunnel send its client one packet more, unasked.
func echoTunnels(t *testing.T, logger *zap.Logger, timing uotTiming) (open func() net.PacketConn, push chan<- struct{}) {
	t.Helper()
	pushes := make(chan struct{})
	wrapper := newTestWrapper(t, []User{{Name: "alice", Password: "secret", Enabled: true}})
	wrapper.logger = logger
	wrapper.uotTiming = timing
	wrapper.defaultSelection = outboundSelection{outbound: &testOutbound{
		open: func(ctx context.Context) (PacketConn, error) {
			far, near := newPacketPipe()
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer closeTest(far)
				buffer := make([]byte, 2048)
				for {
					n, addr, err := far.ReadFrom(buffer)
					if err != nil {
						return
					}
					_, _ = far.WriteTo(buffer[:n], addr)
				}
			}()
			go func() {
				for {
					select {
					case <-pushes:
						_, _ = far.WriteTo([]byte("pushed"), testV4)
					case <-done:
						return
					}
				}
			}()
			return noIPv6{&packetConnAdapter{PacketConn: near}}, nil
		},
	}, name: "test"}
	base := newChanListener()
	t.Cleanup(func() { closeTest(base) })
	go acceptLoop(wrapper.WrapListener(base))
	client := newTestAnyTLSClient(t, base, "secret")
	uotClient := &uot.Client{Dialer: anyTLSTestDialer{client: client}, Version: uot.Version}
	return func() net.PacketConn {
		pc, err := uotClient.ListenPacket(context.Background(), M.SocksaddrFromNet(testV4))
		if err != nil {
			t.Fatalf("ListenPacket() error = %v", err)
		}
		t.Cleanup(func() { closeTest(pc) })
		return pc
	}, pushes
}

func send(t *testing.T, pc net.PacketConn, to *net.UDPAddr, times int) {
	t.Helper()
	for range times {
		if _, err := pc.WriteTo([]byte("ping"), to); err != nil {
			t.Fatalf("WriteTo(%s) error = %v", to, err)
		}
	}
}

func answered(pc net.PacketConn) error {
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _, err := pc.ReadFrom(make([]byte, 2048))
	return err
}

// awaitLog waits, not long, for an entry with message.
func awaitLog(t *testing.T, logs *observer.ObservedLogs, message string) observer.LoggedEntry {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if found := logs.FilterMessage(message).All(); len(found) > 0 {
			return found[0]
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %q logged", message)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A tunnel on which nothing has gone out or come back for five idle checks
// in a row ends, logged at debug; a packet that goes out or comes back starts
// the count again, and a packet that fails to send does not. Without it a
// client stuck or cut off without its connection closing held its stream and
// its outbound socket until TCP gave up.
func TestUDPOverTCPEndsWhenIdle(t *testing.T) {
	ticks := make(chan time.Time)
	checked := make(chan int)
	clock := &testClock{now: time.Unix(1e9, 0), called: make(chan struct{}, 64)}
	timing := uotTiming{
		now:         clock.Now,
		idleTicker:  func() (<-chan time.Time, func()) { return ticks, func() {} },
		idleChecked: func(idle int) { checked <- idle },
	}
	// check runs one idle check and returns the checks in a row it makes
	// that found the tunnel idle.
	check := func() int {
		t.Helper()
		select {
		case ticks <- time.Time{}:
		case <-time.After(3 * time.Second):
			t.Fatal("no tunnel took the idle check")
		}
		return <-checked
	}
	core, logs := observer.New(zapcore.DebugLevel)
	open, push := echoTunnels(t, zap.New(core), timing)
	const idleEnd = "udp over tcp ended: idle"

	used := open()
	send(t, used, testV4, 1)
	if err := answered(used); err != nil {
		t.Fatal(err)
	}
	if idle := check(); idle != 0 {
		t.Fatalf("a packet that went out and came back left %d idle checks", idle)
	}
	for range 4 {
		check()
	}
	// A packet that only comes back, with none going out.
	push <- struct{}{}
	if err := answered(used); err != nil {
		t.Fatalf("the pushed packet: %v", err)
	}
	if idle := check(); idle != 0 {
		t.Fatalf("a packet that came back unasked left %d idle checks", idle)
	}
	for range 4 {
		check()
	}
	// The answer comes back after the packet went out: both are marked.
	send(t, used, testV4, 1)
	if err := answered(used); err != nil {
		t.Fatalf("a tunnel idle for four checks was ended: %v", err)
	}
	if idle := check(); idle != 0 {
		t.Fatalf("a packet after four idle checks left %d", idle)
	}
	// Five idle checks in a row end it. The mark of the packet going out may
	// land after the check that saw its answer, and cost one check more.
	for checks := 1; ; checks++ {
		if idle := check(); idle == idleTicksToEnd {
			break
		}
		if checks == idleTicksToEnd+1 {
			t.Fatalf("not ended after %d checks", checks)
		}
	}
	ended := awaitLog(t, logs, idleEnd)
	if ended.Level != zapcore.DebugLevel || ended.ContextMap()["reason"] != "idle" {
		t.Fatalf("idle end logged as %v %v", ended.Level, ended.ContextMap())
	}

	// Packets that fail to send, one before each check: idle all the same.
	failing := open()
	for want := 1; want <= 5; want++ {
		send(t, failing, testV6, 1)
		clock.await(t, 1)
		if idle := check(); idle != want {
			t.Fatalf("with a failed send before each, idle checks = %d, want %d", idle, want)
		}
	}
	deadline := time.Now().Add(3 * time.Second)
	for logs.FilterMessage(idleEnd).Len() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("a tunnel whose every packet failed to send was not ended as idle")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
