package anytls

import (
	"context"
	"errors"
	"net"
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
