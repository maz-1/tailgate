// SPDX-License-Identifier: MIT
// The Go peer uses the unmodified Tailscale wireguard-go device, UDP bind, and
// channel TUN. Only raw datagrams and test IPv4 payloads cross the stdio bridge.
package oracle

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"expvar"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
)

const wait = 12 * time.Second

type peer struct {
	t                    *testing.T
	input                io.Writer
	output               *bufio.Scanner
	udp                  *net.UDPConn
	goAddr               *net.UDPAddr
	tun                  *tuntest.ChannelTUN
	goPeer               *device.Peer
	initCount, respCount expvar.Int
	hybrid               bool
	mode                 string
}

func setup(t *testing.T, hybrid, goHybrid bool) *peer {
	t.Helper()
	path := os.Getenv("TAILGATE_PQ_PEER")
	if path == "" {
		t.Fatal("TAILGATE_PQ_PEER must name the built Tailgate helper")
	}
	p := &peer{t: t, hybrid: hybrid, mode: "classic", tun: tuntest.NewChannelTUN()}
	if hybrid {
		p.mode = "hybrid"
	}
	cppKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), path)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	p.input, p.output = in, bufio.NewScanner(out)
	if p.command(fmt.Sprintf("%x %x %s", cppKey.Bytes(), goKey.PublicKey().Bytes(), p.mode)) != "ready" {
		t.Fatal("helper setup failed")
	}
	if p.command("mode") != "none" {
		t.Fatal("unestablished peer reported an active session")
	}
	p.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.udp.Close() })
	metrics := device.Metrics{}
	if hybrid {
		metrics.HandshakeHybridInitiatorCompleted = &p.initCount
		metrics.HandshakeHybridResponderCompleted = &p.respCount
	} else {
		metrics.HandshakeInitiatorCompleted = &p.initCount
		metrics.HandshakeResponderCompleted = &p.respCount
	}
	dev := device.NewDevice(p.tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "go-peer: "), device.WithMetrics(metrics))
	t.Cleanup(dev.Close)
	cfg := fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nhybrid=%t\nallowed_ip=192.0.2.0/25\nendpoint=%s\n", goKey.Bytes(), cppKey.PublicKey().Bytes(), goHybrid, p.udp.LocalAddr())
	if err := dev.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	p.goPeer = dev.LookupPeer(device.NoisePublicKey(cppKey.PublicKey().Bytes()))
	if p.goPeer == nil {
		t.Fatal("Go peer missing")
	}
	return p
}

func (p *peer) command(s string) string {
	p.t.Helper()
	if _, err := fmt.Fprintln(p.input, s); err != nil {
		p.t.Fatal(err)
	}
	if !p.output.Scan() {
		p.t.Fatalf("C++ helper exited without reply: %v", p.output.Err())
	}
	return p.output.Text()
}
func (p *peer) decode(s string) []byte {
	p.t.Helper()
	if s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		p.t.Fatal(err)
	}
	return b
}
func (p *peer) receive(buf []byte) (reply, plaintext []byte) {
	p.t.Helper()
	parts := strings.Fields(p.command("receive " + hex.EncodeToString(buf)))
	if len(parts) != 2 {
		p.t.Fatalf("Tailgate rejected Go datagram (type=%#x, bytes=%d): %s", binary.LittleEndian.Uint32(buf), len(buf), parts)
	}
	return p.decode(parts[0]), p.decode(parts[1])
}
func (p *peer) readUDP() []byte {
	p.t.Helper()
	if err := p.udp.SetReadDeadline(time.Now().Add(wait)); err != nil {
		p.t.Fatal(err)
	}
	b := make([]byte, 4096)
	n, addr, err := p.udp.ReadFromUDP(b)
	if err != nil {
		p.t.Fatal(err)
	}
	if !addr.IP.IsLoopback() || (p.goAddr != nil && p.goAddr.Port != addr.Port) {
		p.t.Fatalf("unexpected datagram source %v", addr)
	}
	p.goAddr = addr
	return b[:n]
}
func (p *peer) sendUDP(b []byte) {
	p.t.Helper()
	if _, err := p.udp.WriteToUDP(b, p.goAddr); err != nil {
		p.t.Fatal(err)
	}
}
func (p *peer) check(b []byte, typ uint32, size int) {
	p.t.Helper()
	if len(b) != size || binary.LittleEndian.Uint32(b) != typ {
		p.t.Fatalf("wanted type %#x and %d bytes, got %d bytes, header %x", typ, size, len(b), b[:min(4, len(b))])
	}
}
func (p *peer) sizes() (int, int) {
	if p.hybrid {
		return device.MessageHybridInitiationSize, device.MessageHybridResponseSize
	}
	return device.MessageInitiationSize, device.MessageResponseSize
}

// Drive both encrypted directions and check that packets use this exchange's
// receiver indices (not a previous keypair still in the rekey overlap window).
func (p *peer) traffic(epoch byte, goIndex, cppIndex uint32) {
	p.t.Helper()
	cppIP := netip.AddrFrom4([4]byte{192, 0, 2, epoch})
	goIP := netip.AddrFrom4([4]byte{192, 0, 2, 128 + epoch})
	toGo := tuntest.Ping(goIP, cppIP)
	encrypted := p.decode(p.command("encrypt " + hex.EncodeToString(toGo)))
	if len(encrypted) < 16 || binary.LittleEndian.Uint32(encrypted) != 4 || binary.LittleEndian.Uint32(encrypted[4:]) != goIndex {
		p.t.Fatal("Tailgate did not use the expected transport keypair")
	}
	p.sendUDP(encrypted)
	select {
	case got := <-p.tun.Inbound:
		if !bytes.Equal(got, toGo) {
			p.t.Fatal("Go received different IPv4 plaintext")
		}
	case <-time.After(wait):
		p.t.Fatal("Go did not receive Tailgate plaintext")
	}
	toCpp := tuntest.Ping(cppIP, goIP)
	select {
	case p.tun.Outbound <- toCpp:
	case <-time.After(wait):
		p.t.Fatal("Go TUN did not accept test packet")
	}
	frame := p.readUDP()
	if len(frame) < 16 || binary.LittleEndian.Uint32(frame) != 4 || binary.LittleEndian.Uint32(frame[4:]) != cppIndex {
		p.t.Fatal("Go did not use the expected transport keypair")
	}
	reply, plain := p.receive(frame)
	if len(reply) != 0 || !bytes.Equal(plain, toCpp) {
		p.t.Fatal("Tailgate received different IPv4 plaintext")
	}
	if got := p.command("mode"); got != p.mode {
		p.t.Fatalf("Tailgate active protocol=%s, want %s", got, p.mode)
	}
}

func exercise(t *testing.T, hybrid, dropFirst bool) {
	p := setup(t, hybrid, hybrid)
	is, rs := p.sizes()
	if err := p.goPeer.SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}
	init := p.readUDP()
	p.check(init, 1, is)
	retry := uint32(0)
	if dropFirst { // A real upstream timer fires; no edits to authenticated bytes.
		retry = 1 << 31
		init = p.readUDP()
		p.check(init, 1|retry, is)
	}
	resp, _ := p.receive(init)
	p.check(resp, 2|retry, rs)
	p.sendUDP(resp)
	confirmation := p.readUDP()
	p.check(confirmation, 4, device.MessageKeepaliveSize)
	p.receive(confirmation)
	p.traffic(1, binary.LittleEndian.Uint32(init[4:]), binary.LittleEndian.Uint32(resp[4:]))
	if p.initCount.Value() != 1 {
		t.Fatal("upstream did not report expected initiator protocol")
	}

	// Rekey in the opposite direction, without resetting either peer.
	rekey := p.decode(p.command("initiate"))
	p.check(rekey, 1, is)
	p.sendUDP(rekey)
	response := p.readUDP()
	p.check(response, 2, rs)
	ack, _ := p.receive(response)
	p.check(ack, 4, device.MessageKeepaliveSize)
	p.sendUDP(ack)
	p.traffic(2, binary.LittleEndian.Uint32(response[4:]), binary.LittleEndian.Uint32(rekey[4:]))
	if p.respCount.Value() != 1 {
		t.Fatal("upstream did not report expected responder protocol")
	}
	t.Logf("%s Go→Tailgate handshake + Tailgate→Go rekey (%d/%d bytes); both keypairs carried authenticated IPv4 in both directions", p.mode, is, rs)
}

// A capability-policy mismatch must not bootstrap a session in a different mode.
// These are valid, unmodified initiations from an actual upstream peer.
func TestMismatchedPeerMode(t *testing.T) {
	for _, goHybrid := range []bool{false, true} {
		t.Run(fmt.Sprintf("go-hybrid=%t", goHybrid), func(t *testing.T) {
			p := setup(t, !goHybrid, goHybrid)
			if err := p.goPeer.SendHandshakeInitiation(false); err != nil {
				t.Fatal(err)
			}
			frame := p.readUDP()
			want := device.MessageInitiationSize
			if goHybrid {
				want = device.MessageHybridInitiationSize
			}
			p.check(frame, 1, want)
			if p.command("receive "+hex.EncodeToString(frame)) != "rejected" || p.command("mode") != "none" {
				t.Fatal("unexpected initiation established or altered a session")
			}
		})
	}
}

func TestWireCompatibility(t *testing.T) {
	t.Run("classic", func(t *testing.T) { exercise(t, false, false) })
	t.Run("hybrid", func(t *testing.T) { exercise(t, true, false) })
	t.Run("hybrid-retry", func(t *testing.T) { exercise(t, true, true) })
}
