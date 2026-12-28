package main

import (
	"encoding/binary"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestXXHashEmptyVectors(t *testing.T) {
	if xxHash32(nil, 0) != 0x02CC5D05 || xxHash64(nil, 0) != 0xEF46DB3751D8E999 {
		t.Fatal("xxhash vectors")
	}
}

func TestBitPackedGoldenVectors(t *testing.T) {
	var w bitWriter
	w.writeUint32BP(1917)
	w.writeUint64BP(1)
	if string(w.buf) != "\xEA\x3B\x11" {
		t.Fatalf("% x", w.buf)
	}
}

type testClient struct {
	t       *testing.T
	conn    *net.UDPConn
	seq     uint16
	id      uint16
	session uint32
}

var testHashes = []uint32{
	hashConnectionApproved, hashConnectionRequest,
	xxHash32([]byte("Unity.Netcode.DisconnectReasonMessage"), 0),
	hashNamedMessage, hashTimeSync,
}

func (c *testClient) write(b []byte) {
	c.conn.Write(append(b, tachyonPlaintextTrailer))
}

func (c *testClient) reliable(data []byte) {
	p := []byte{tachyonPropChanneled, 0, 0, lnlReliableOrdered}
	binary.LittleEndian.PutUint16(p[1:], c.seq)
	c.seq++
	c.write(append(p, data...))
}

// next returns the next NGO batch (skipping TimeSync), acking reliable ones.
func (c *testClient) next(timeout time.Duration) []byte {
	buf := make([]byte, 8192)
	c.conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		n, err := c.conn.Read(buf)
		if err != nil {
			return nil
		}
		p := buf[:n-1]
		var batch []byte
		switch p[0] & 0x1F {
		case tachyonPropChanneled:
			ack := make([]byte, 13)
			ack[0], ack[3] = tachyonPropAck, p[3]
			seq := binary.LittleEndian.Uint16(p[1:])
			ack[4+seq%64/8] |= 1 << (seq % 8)
			c.write(ack)
			batch = p[4:]
		case tachyonPropUnreliable:
			batch = p[1:]
		default:
			continue
		}
		msgs, ok := parseBatch(batch)
		if !ok {
			c.t.Fatal("bad batch from server")
		}
		if msgs[0].typeIdx == 4 {
			continue
		}
		return append([]byte(nil), msgs[0].payload...)
	}
}

func (c *testClient) diss() []byte {
	m := c.next(2 * time.Second)
	if m == nil || binary.LittleEndian.Uint16(m) != namedDissonanceToClient {
		c.t.Fatalf("expected Dissonance packet, got %x", m)
	}
	return m[6:]
}

func (c *testClient) sendDiss(p []byte) {
	msg := binary.LittleEndian.AppendUint16(nil, namedDissonanceToServer)
	msg = binary.LittleEndian.AppendUint32(msg, uint32(len(p)))
	c.reliable(buildBatch([]mlapiMessage{{typeIdx: 3, payload: append(msg, p...)}}))
}

func joinTestClient(t *testing.T, srv *voiceServer, account int) *testClient {
	t.Helper()
	c := &testClient{t: t, conn: voiceDial(t, srv.addr)}
	syn, _ := hexDecode("050d0000000ade21a75d5edf080000000010020013bf7f0000010000000000000000010011")
	c.conn.Write(syn)
	var w bitWriter
	w.writeInt32BP(int32(len(testHashes)))
	for _, h := range testHashes {
		w.buf = binary.LittleEndian.AppendUint32(w.buf, h)
		w.writeInt32BP(0)
	}
	w.buf = append(w.buf, make([]byte, 8)...)
	w.buf = append(w.buf, `....{"AI":"`+strconv.Itoa(account)+`","AT":"x"}`...)
	c.reliable(buildBatch([]mlapiMessage{{typeIdx: 1, payload: w.buf}}))
	if c.next(2*time.Second) == nil {
		t.Fatal("not approved")
	}
	c.sendDiss([]byte{0x8b, 0xc7, dissHandshakeRequest, 1, 0, 0, 3, 0xc0, 0, 0, 0xbb, 0x80, 0, 1})
	resp := c.diss()
	if len(resp) != 15 || resp[2] != dissHandshakeResponse {
		t.Fatalf("handshake response %x", resp)
	}
	c.session = binary.BigEndian.Uint32(resp[3:])
	c.id = binary.BigEndian.Uint16(resp[7:])
	return c
}

func (c *testClient) voice(sender uint16, to uint16) {
	inner := binary.BigEndian.AppendUint16(dissPacket(dissVoiceData, c.session), sender)
	inner = append(inner, "opus"...)
	p := append(dissPacket(dissServerRelayUnrel, c.session), 1)
	p = binary.BigEndian.AppendUint16(p, to)
	p = binary.BigEndian.AppendUint16(p, uint16(len(inner)))
	c.sendDiss(append(p, inner...))
}

func TestTachyonVoiceRelayAndRoomScoping(t *testing.T) {
	srv := startVoiceTestServer(t)
	srv.tachyonMu.Lock()
	srv.tachyon.lookupRoom = func(a string) int {
		if a == "3" {
			return 8
		}
		return 7
	}
	srv.tachyonMu.Unlock()
	a, b, other := joinTestClient(t, srv, 1), joinTestClient(t, srv, 2), joinTestClient(t, srv, 3)
	if a.session != b.session || a.session == other.session {
		t.Fatal("sessions must be per room")
	}
	a.voice(a.id, b.id)
	if got := b.diss(); got[2] != dissVoiceData || string(got[9:]) != "opus" {
		t.Fatalf("relay %x", got)
	}
	a.voice(b.id, b.id) // forged sender
	a.voice(a.id, other.id)
	if b.next(300*time.Millisecond) != nil || other.next(300*time.Millisecond) != nil {
		t.Fatal("forged or cross-room voice delivered")
	}

	// Reconnect keeps the id and drops the old session.
	again := joinTestClient(t, srv, 1)
	if again.id != a.id {
		t.Fatalf("id %d -> %d", a.id, again.id)
	}
}

func TestTachyonAckAndPing(t *testing.T) {
	srv := startVoiceTestServer(t)
	c := &testClient{t: t, conn: voiceDial(t, srv.addr)}
	syn, _ := hexDecode("050d0000000ade21a75d5edf080000000010020013bf7f0000010000000000000000010011")
	c.conn.Write(syn)
	buf := make([]byte, 100)
	c.conn.SetReadDeadline(time.Now().Add(time.Second))
	c.conn.Read(buf)

	c.write([]byte{tachyonPropPing, 1, 0}) // real pings are 3 bytes
	n, _ := c.conn.Read(buf)
	if n != 12 || buf[0] != tachyonPropPong {
		t.Fatalf("pong %x", buf[:n])
	}
	c.reliable([]byte("junk"))
	n, _ = c.conn.Read(buf)
	if n != 14 || buf[0] != tachyonPropAck || buf[3] != 2 || buf[4] != 1 {
		t.Fatalf("ack %x", buf[:n])
	}
}
