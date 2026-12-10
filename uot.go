package anytls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

// maxReportedDrops bounds the targets one tunnel reports dropped packets for.
const maxReportedDrops = 64

// A tunnel whose every packet has failed to send, for at least
// failingSendsToEnd packets over failingForToEnd, ends: its outbound is taken
// for broken, and the client, connecting again, gets a new one. A packet sent
// in between starts the count again, so a client mixing a target it cannot
// reach with one it can is not ended.
const (
	failingSendsToEnd = 3
	failingForToEnd   = 30 * time.Second
)

// errUDPOutboundFailing ends a tunnel whose outbound has failed every packet.
var errUDPOutboundFailing = errors.New("every UDP packet failed to send")

// A tunnel on which no packet has gone out and none come back for
// idleTicksToEnd ticks of idleTick in a row, between 5 and 6 minutes, ends.
// Clients end their own idle tunnels; this is for one that cannot any more,
// stuck or cut off without its connection closing, whose tunnel would
// otherwise hold its stream and its outbound socket until TCP gives up.
const (
	idleTick       = time.Minute
	idleTicksToEnd = 5
)

// errUDPIdle ends a tunnel that has carried nothing for idleTicksToEnd ticks.
var errUDPIdle = errors.New("UDP tunnel idle")

// uotTiming is the clocks of a UDP-over-TCP relay; a nil one is the real one.
type uotTiming struct {
	// now is the clock of the failing-send check.
	now func() time.Time
	// idleTicker ticks the idle check of a tunnel, until stop is called.
	idleTicker func() (ticks <-chan time.Time, stop func())
	// idleChecked is told of each idle check done, with the checks in a row
	// that found the tunnel idle.
	idleChecked func(idle int)
}

func (t uotTiming) withDefaults() uotTiming {
	if t.now == nil {
		t.now = time.Now
	}
	if t.idleTicker == nil {
		t.idleTicker = func() (<-chan time.Time, func()) {
			ticker := time.NewTicker(idleTick)
			return ticker.C, ticker.Stop
		}
	}
	if t.idleChecked == nil {
		t.idleChecked = func(int) {}
	}
	return t
}

// relayUDPOverTCP relays a UDP-over-TCP tunnel to outbound until either side
// ends, until every packet has failed to send for failingForToEnd, or until
// it has carried nothing for idleTicksToEnd ticks. onDrop,
// when not nil, is told of a packet dropped because its target could not be
// sent to, once for each target of the tunnel.
func relayUDPOverTCP(ctx context.Context, inbound *uot.Conn, outbound PacketConn, timing uotTiming, onClose N.CloseHandlerFunc, onDrop func(destination M.Socksaddr, err error)) {
	timing = timing.withDefaults()
	var once sync.Once
	done := make(chan struct{})
	closeAll := func(err error) {
		once.Do(func() {
			close(done)
			if onClose != nil {
				onClose(err)
			}
			_ = inbound.Close()
			_ = outbound.Close()
		})
	}

	// active is set by a packet that goes out or comes back, and cleared at
	// each tick.
	var active atomic.Bool
	go func() {
		ticks, stop := timing.idleTicker()
		defer stop()
		idle := 0
		for {
			select {
			case <-ctx.Done():
				closeAll(ctx.Err())
				return
			case <-done:
				return
			case <-ticks:
				if active.Swap(false) {
					idle = 0
				} else {
					idle++
				}
				timing.idleChecked(idle)
				if idle >= idleTicksToEnd {
					closeAll(fmt.Errorf("%w for %d checks", errUDPIdle, idle))
					return
				}
			}
		}
	}()

	go func() {
		closeAll(proxyUOTToPacket(inbound, outbound, timing.now, &active, onDrop))
	}()
	go func() {
		closeAll(proxyPacketToUOT(outbound, inbound, &active))
	}()
}

func proxyUOTToPacket(inbound *uot.Conn, outbound PacketConn, now func() time.Time, active *atomic.Bool, onDrop func(destination M.Socksaddr, err error)) error {
	packet := buf.NewPacket()
	defer packet.Release()
	// A client that keeps sending to a target it cannot reach is told of
	// once, not at every packet.
	var reported map[M.Socksaddr]struct{}
	// failures counts the sends failed since the last that went out, the
	// first of them at failingSince.
	var (
		failures     int
		failingSince time.Time
	)

	for {
		packet.Reset()
		destination, err := inbound.ReadPacket(packet)
		if err != nil {
			return err
		}
		if err := outbound.WritePacket(packet.Bytes(), destination); err != nil {
			// A target this server cannot send to (no IPv6 route, a name
			// that does not resolve) costs that packet only, as UDP does;
			// the tunnel ends only when the outbound itself is closed.
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			at := now()
			if failures == 0 {
				failingSince = at
			}
			failures++
			if failing := at.Sub(failingSince); failures >= failingSendsToEnd && failing >= failingForToEnd {
				return fmt.Errorf("%w for %s (%d packets), the last to %s: %w", errUDPOutboundFailing, failing.Round(time.Second), failures, destination, err)
			}
			if onDrop != nil {
				if _, ok := reported[destination]; !ok && len(reported) < maxReportedDrops {
					if reported == nil {
						reported = make(map[M.Socksaddr]struct{})
					}
					reported[destination] = struct{}{}
					onDrop(destination, err)
				}
			}
			continue
		}
		failures = 0
		active.Store(true)
	}
}

func proxyPacketToUOT(inbound PacketConn, outbound *uot.Conn, active *atomic.Bool) error {
	data := make([]byte, buf.UDPBufferSize)

	for {
		n, source, err := inbound.ReadPacket(data)
		if err != nil {
			return err
		}
		// Marked before it is passed on: what the client sees of it comes
		// after.
		active.Store(true)
		if err := outbound.WritePacket(buf.As(data[:n]), source); err != nil {
			return err
		}
	}
}
