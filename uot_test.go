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
	defer func(old func() time.Time) { uotNow = old }(uotNow)
	uotNow = clock.Now

	wrapper := newTestWrapper(t, []User{{Name: "alice", Password: "secret", Enabled: true}})
	core, logs := observer.New(zapcore.InfoLevel)
	wrapper.logger = zap.New(core)
	wrapper.defaultSelection = outboundSelection{outbound: &testOutbound{
		// Each tunnel its own outbound, answering IPv4 and failing IPv6.
		open: func(ctx context.Context) (PacketConn, error) {
			far, near := newPacketPipe()
			go func() {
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
			return noIPv6{&packetConnAdapter{PacketConn: near}}, nil
		},
	}, name: "test"}
	base := newChanListener()
	defer closeTest(base)
	go acceptLoop(wrapper.WrapListener(base))
	client := newTestAnyTLSClient(t, base, "secret")
	uotClient := &uot.Client{Dialer: anyTLSTestDialer{client: client}, Version: uot.Version}

	v4 := M.ParseSocksaddr("1.1.1.1:3478").UDPAddr()
	v6 := M.ParseSocksaddr("[2001:4860:4864:5:8000::1]:19302").UDPAddr()
	open := func() net.PacketConn {
		pc, err := uotClient.ListenPacket(context.Background(), M.SocksaddrFromNet(v4))
		if err != nil {
			t.Fatalf("ListenPacket() error = %v", err)
		}
		t.Cleanup(func() { closeTest(pc) })
		return pc
	}
	send := func(pc net.PacketConn, to *net.UDPAddr, times int) {
		t.Helper()
		for range times {
			if _, err := pc.WriteTo([]byte("ping"), to); err != nil {
				t.Fatalf("WriteTo(%s) error = %v", to, err)
			}
		}
	}
	answered := func(pc net.PacketConn) error {
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, _, err := pc.ReadFrom(make([]byte, 2048))
		return err
	}

	// IPv6 failing on and on, with IPv4 going out in between: kept.
	mixed := open()
	send(mixed, v6, 3)
	clock.await(t, 3)
	send(mixed, v4, 1)
	if err := answered(mixed); err != nil {
		t.Fatalf("IPv4 after failed IPv6: %v", err)
	}
	clock.advance(time.Minute)
	send(mixed, v6, 3)
	clock.await(t, 3)
	send(mixed, v4, 1)
	if err := answered(mixed); err != nil {
		t.Fatalf("a tunnel whose IPv4 packets went out was ended: %v", err)
	}

	// Nothing but failures, for 30 s: ended.
	failing := open()
	send(failing, v6, 3)
	clock.await(t, 3)
	clock.advance(29 * time.Second)
	send(failing, v6, 1)
	clock.await(t, 1)
	clock.advance(time.Second)
	send(failing, v6, 1)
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
