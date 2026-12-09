package anytls

import (
	"context"
	"errors"
	"net"
	"sync"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
)

func relayUDPOverTCP(ctx context.Context, inbound *uot.Conn, outbound PacketConn, onClose N.CloseHandlerFunc) {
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
		closeAll(proxyUOTToPacket(inbound, outbound))
	}()
	go func() {
		closeAll(proxyPacketToUOT(outbound, inbound))
	}()
}

func proxyUOTToPacket(inbound *uot.Conn, outbound PacketConn) error {
	packet := buf.NewPacket()
	defer packet.Release()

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
			continue
		}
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
