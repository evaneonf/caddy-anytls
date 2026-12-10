package anytls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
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

// uotNow is the clock of the failing-send check. Tests set their own.
var uotNow = time.Now

// relayUDPOverTCP relays a UDP-over-TCP tunnel to outbound until either side
// ends, or until every packet has failed to send for failingForToEnd. onDrop,
// when not nil, is told of a packet dropped because its target could not be
// sent to, once for each target of the tunnel.
func relayUDPOverTCP(ctx context.Context, inbound *uot.Conn, outbound PacketConn, onClose N.CloseHandlerFunc, onDrop func(destination M.Socksaddr, err error)) {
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

	go func() {
		select {
		case <-ctx.Done():
			closeAll(ctx.Err())
		case <-done:
		}
	}()

	go func() {
		closeAll(proxyUOTToPacket(inbound, outbound, onDrop))
	}()
	go func() {
		closeAll(proxyPacketToUOT(outbound, inbound))
	}()
}

func proxyUOTToPacket(inbound *uot.Conn, outbound PacketConn, onDrop func(destination M.Socksaddr, err error)) error {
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
			now := uotNow()
			if failures == 0 {
				failingSince = now
			}
			failures++
			if failing := now.Sub(failingSince); failures >= failingSendsToEnd && failing >= failingForToEnd {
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
	}
}

func proxyPacketToUOT(inbound PacketConn, outbound *uot.Conn) error {
	data := make([]byte, buf.UDPBufferSize)

	for {
		n, source, err := inbound.ReadPacket(data)
		if err != nil {
			return err
		}
		if err := outbound.WritePacket(buf.As(data[:n]), source); err != nil {
			return err
		}
	}
}
