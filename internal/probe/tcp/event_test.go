// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package tcp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/probe/gotls"
)

// wireEvent holds the fields of struct tcp_event (kern/tcp_kern.c), which has the
// same layout as struct go_tls_event (kern/gotls_kern.c).
type wireEvent struct {
	ts        uint64
	pid, tid  uint32
	dataLen   int32
	eventType uint8
	lastSeg   uint8
	segIdx    uint8
	fd        uint32
	srcIP     [16]byte
	srcPort   uint16
	dstIP     [16]byte
	dstPort   uint16
	ipVersion uint8
	comm      [16]byte
	prevTS    uint64
	payload   []byte
}

// bytes encodes w by hand, field by field at the C offsets (little-endian), with
// the explicit padding bytes zeroed. It deliberately does not reuse Event's
// decoder, so a layout mistake in DecodeFromBytes cannot cancel itself out.
func (w wireEvent) bytes(t *testing.T) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	put := func(v any) {
		if err := binary.Write(buf, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write: %v", err)
		}
	}
	put(w.ts)        // 0
	put(w.pid)       // 8
	put(w.tid)       // 12
	put(w.dataLen)   // 16
	put(w.eventType) // 20
	put(w.lastSeg)   // 21
	put(w.segIdx)    // 22
	put(uint8(0))    // 23 pad
	put(w.fd)        // 24
	put(w.srcIP)     // 28
	put(w.srcPort)   // 44
	put(uint16(0))   // 46 pad2
	put(w.dstIP)     // 48
	put(w.dstPort)   // 64
	put(w.ipVersion) // 66
	put(uint8(0))    // 67 pad3
	put(w.comm)      // 68
	put(uint32(0))   // 84 pad4
	put(w.prevTS)    // 88
	if buf.Len() != eventHeaderSize {
		t.Fatalf("hand-built header is %d bytes, want %d", buf.Len(), eventHeaderSize)
	}
	buf.Write(w.payload) // 96
	return buf.Bytes()
}

func ip4(a, b, c, d byte) (ip [16]byte) {
	ip[0], ip[1], ip[2], ip[3] = a, b, c, d
	return ip
}

func comm(s string) (c [16]byte) {
	copy(c[:], s)
	return c
}

func sampleWire(eventType uint8) wireEvent {
	return wireEvent{
		ts:        123456789,
		pid:       4242,
		tid:       4243,
		eventType: eventType,
		lastSeg:   1,
		segIdx:    2,
		fd:        0xdeadbeef,
		srcIP:     ip4(10, 1, 2, 3),
		srcPort:   54321,
		dstIP:     ip4(10, 9, 8, 7),
		dstPort:   9200,
		ipVersion: 4,
		comm:      comm("opensearch"),
		prevTS:    123000000,
	}
}

func TestDecodeFromBytesRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventType uint8
		payload   string
	}{
		{name: "send", eventType: 0, payload: "GET /_search HTTP/1.1\r\n\r\n"},
		{name: "recv", eventType: 1, payload: "HTTP/1.1 200 OK\r\n\r\n{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sampleWire(tc.eventType)
			w.payload = []byte(tc.payload)
			w.dataLen = int32(len(tc.payload))
			raw := w.bytes(t)
			// Trailing bytes past data_len (the unused rest of the kernel's data[]
			// buffer) must be ignored: len is honoured, not the record size.
			raw = append(raw, []byte("TRAILING-GARBAGE")...)

			var e Event
			if err := e.DecodeFromBytes(raw); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if e.BpfMonoNs != w.ts || e.Timestamp != w.ts {
				t.Errorf("ts = %d/%d, want %d", e.Timestamp, e.BpfMonoNs, w.ts)
			}
			if e.Pid != w.pid || e.Tid != w.tid {
				t.Errorf("pid/tid = %d/%d, want %d/%d", e.Pid, e.Tid, w.pid, w.tid)
			}
			if e.DataLen != w.dataLen || e.EventType != w.eventType || e.LastSeg != w.lastSeg || e.SegIdx != w.segIdx {
				t.Errorf("len/type/last/seg = %d/%d/%d/%d, want %d/%d/%d/%d",
					e.DataLen, e.EventType, e.LastSeg, e.SegIdx, w.dataLen, w.eventType, w.lastSeg, w.segIdx)
			}
			if e.Fd != w.fd {
				t.Errorf("fd = %#x, want %#x", e.Fd, w.fd)
			}
			if e.SrcIP != w.srcIP || e.SrcPort != w.srcPort || e.DstIP != w.dstIP || e.DstPort != w.dstPort || e.IPVersion != w.ipVersion {
				t.Errorf("tuple fields = %v:%d %v:%d v%d, want %v:%d %v:%d v%d",
					e.SrcIP, e.SrcPort, e.DstIP, e.DstPort, e.IPVersion, w.srcIP, w.srcPort, w.dstIP, w.dstPort, w.ipVersion)
			}
			if e.Comm != w.comm {
				t.Errorf("comm = %q, want %q", e.Comm, w.comm)
			}
			if e.PrevTS != w.prevTS {
				t.Errorf("prev_ts = %d, want %d", e.PrevTS, w.prevTS)
			}
			if string(e.Data) != tc.payload {
				t.Errorf("data = %q, want %q", e.Data, tc.payload)
			}
		})
	}

	t.Run("len exceeds buffer", func(t *testing.T) {
		w := sampleWire(0)
		w.payload = []byte("short")
		w.dataLen = 100
		var e Event
		if err := e.DecodeFromBytes(w.bytes(t)); err == nil {
			t.Fatal("DecodeFromBytes accepted data_len larger than the record")
		}
	})
	t.Run("len exceeds MaxDataSize", func(t *testing.T) {
		w := sampleWire(0)
		w.payload = make([]byte, MaxDataSize+1)
		w.dataLen = MaxDataSize + 1
		var e Event
		if err := e.DecodeFromBytes(w.bytes(t)); err == nil {
			t.Fatal("DecodeFromBytes accepted data_len larger than MaxDataSize")
		}
	})
}

var gotlsPreamble = regexp.MustCompile(`^PID:\d+, TID:\d+, Comm:[^,]*, FD:\d+, Tuple:[^,]+, Type:(WRITE|READ), Last:[01], Seg:\d+, Prev:\d+, TS:\d+, Len:\d+\nData:\n`)

func TestStringPreambleMatchesGoTLSShape(t *testing.T) {
	for _, tc := range []struct {
		name      string
		eventType uint8
		wantType  string
		wantTuple string
	}{
		{name: "send", eventType: 0, wantType: "WRITE", wantTuple: "[10.1.2.3]:54321->[10.9.8.7]:9200"},
		{name: "recv", eventType: 1, wantType: "READ", wantTuple: "[10.9.8.7]:9200->[10.1.2.3]:54321"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := sampleWire(tc.eventType)
			w.payload = []byte("payload")
			w.dataLen = int32(len(w.payload))
			raw := w.bytes(t)

			var e Event
			if err := e.DecodeFromBytes(raw); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			got := e.String()
			m := gotlsPreamble.FindStringSubmatch(got)
			if m == nil {
				t.Fatalf("String() does not match the gotls preamble:\n%s", got)
			}
			if m[1] != tc.wantType {
				t.Errorf("Type:%s, want Type:%s", m[1], tc.wantType)
			}
			wantFull := "PID:4242, TID:4243, Comm:opensearch, FD:3735928559, Tuple:" + tc.wantTuple +
				", Type:" + tc.wantType + ", Last:1, Seg:2, Prev:123000000, TS:123456789, Len:7\nData:\npayload"
			if got != wantFull {
				t.Errorf("String() =\n%q\nwant\n%q", got, wantFull)
			}

			// The same bytes decoded as a gotls event must print identically: the
			// event_type values and their Type: words are the same in both modules.
			var g gotls.GoTLSDataEvent
			if err := g.DecodeFromBytes(raw); err != nil {
				t.Fatalf("gotls DecodeFromBytes: %v", err)
			}
			if gs := g.String(); gs != got {
				t.Errorf("tcp String() differs from gotls String() for the same bytes:\ntcp:   %q\ngotls: %q", got, gs)
			}
		})
	}
}

func TestUUIDDistinctPerDirectionAndTuple(t *testing.T) {
	decode := func(w wireEvent) *Event {
		t.Helper()
		var e Event
		if err := e.DecodeFromBytes(w.bytes(t)); err != nil {
			t.Fatalf("DecodeFromBytes: %v", err)
		}
		return &e
	}

	send := decode(sampleWire(0))
	recv := decode(sampleWire(1))
	if send.UUID() == recv.UUID() {
		t.Errorf("send and recv on the same socket share UUID %q", send.UUID())
	}
	if want := "tcp:4242_send_10.1.2.3:54321-10.9.8.7:9200"; send.UUID() != want {
		t.Errorf("send UUID = %q, want %q", send.UUID(), want)
	}
	if want := "tcp:4242_recv_10.1.2.3:54321-10.9.8.7:9200"; recv.UUID() != want {
		t.Errorf("recv UUID = %q, want %q", recv.UUID(), want)
	}

	// Same pid, same socket pointer (fd), same direction; only the ephemeral port
	// differs, as when a freed socket's memory is reused for a new connection.
	w := sampleWire(0)
	w.srcPort++
	reused := decode(w)
	if reused.UUID() == send.UUID() {
		t.Errorf("connections differing only in src port share UUID %q", send.UUID())
	}

	if send.Type() != domain.EventTypeOutput {
		t.Errorf("Type() = %v, want EventTypeOutput", send.Type())
	}
}

// TestEventFromKernelFixture decodes one real tcp_event from the B3 manual run: the
// first send of a grpc-go h2c client connection (kprobe/kretprobe tcp_sendmsg on
// Linux 7.2.12, arm64), rebuilt byte for byte from that run's --hex output (every
// header field is printed in the preamble; the 24 data bytes are the HTTP/2 client
// connection preface, which carries no request data).
func TestEventFromKernelFixture(t *testing.T) {
	raw, err := os.ReadFile("testdata/send_h2_preface.bin")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if len(raw) != eventHeaderSize+24 {
		t.Fatalf("fixture is %d bytes, want %d", len(raw), eventHeaderSize+24)
	}
	var e Event
	if err := e.DecodeFromBytes(raw); err != nil {
		t.Fatalf("DecodeFromBytes: %v", err)
	}
	if e.IsRead() || e.EventType != eventTypeSend {
		t.Errorf("event_type = %d, want send (0)", e.EventType)
	}
	if e.IPVersion != 4 || e.GetTuple() != "[127.0.0.1]:42788->[127.0.0.1]:19200" {
		t.Errorf("tuple = %q (v%d), want [127.0.0.1]:42788->[127.0.0.1]:19200 (v4)", e.GetTuple(), e.IPVersion)
	}
	if e.DataLen != 24 || e.LastSeg != 1 || e.SegIdx != 0 || e.PrevTS != 0 {
		t.Errorf("len/last/seg/prev = %d/%d/%d/%d, want 24/1/0/0", e.DataLen, e.LastSeg, e.SegIdx, e.PrevTS)
	}
	if want := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"; string(e.GetData()) != want {
		t.Errorf("data = %q, want the HTTP/2 client preface", e.GetData())
	}
	got := e.String()
	if !gotlsPreamble.MatchString(got) {
		t.Fatalf("String() does not match the gotls preamble:\n%s", got)
	}
	want := "PID:1533167, TID:1533171, Comm:grpc-client, FD:2682149376, Tuple:[127.0.0.1]:42788->[127.0.0.1]:19200, " +
		"Type:WRITE, Last:1, Seg:0, Prev:0, TS:102061223473714, Len:24\nData:\n"
	if !strings.HasPrefix(got, want) {
		t.Errorf("String() preamble =\n%q\nwant\n%q", got[:len(want)], want)
	}
	if e.UUID() != "tcp:1533167_send_127.0.0.1:42788-127.0.0.1:19200" {
		t.Errorf("UUID() = %q", e.UUID())
	}
}

// TestEventFromKernelFixtureRecv decodes one real tcp_event from the B4 manual run:
// the first receive of a grpc-go h2c server connection (kprobe/kretprobe
// tcp_recvmsg filtered by cgroup and local port 19200, Linux 7.2.12, arm64), saved
// byte for byte from the perf ring's raw sample (its trailing 4 perf alignment
// bytes dropped): header + the 24-byte HTTP/2 client connection preface the
// server read first, which carries no request data.
func TestEventFromKernelFixtureRecv(t *testing.T) {
	raw, err := os.ReadFile("testdata/recv_h2_preface.bin")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if len(raw) != eventHeaderSize+24 {
		t.Fatalf("fixture is %d bytes, want %d", len(raw), eventHeaderSize+24)
	}
	var e Event
	if err := e.DecodeFromBytes(raw); err != nil {
		t.Fatalf("DecodeFromBytes: %v", err)
	}
	if !e.IsRead() || e.EventType != eventTypeRecv {
		t.Errorf("event_type = %d, want recv (1)", e.EventType)
	}
	// A server socket: the local port is the listening port, the tuple is printed
	// remote->local for a read.
	if e.IPVersion != 4 || e.SrcPort != 19200 || e.DstPort == 0 {
		t.Errorf("ports = local %d remote %d (v%d), want local 19200 (v4)", e.SrcPort, e.DstPort, e.IPVersion)
	}
	if !strings.HasSuffix(e.GetTuple(), "->[127.0.0.1]:19200") {
		t.Errorf("tuple = %q, want remote->[127.0.0.1]:19200", e.GetTuple())
	}
	if e.DataLen != 24 || e.LastSeg != 1 || e.SegIdx != 0 || e.PrevTS != 0 {
		t.Errorf("len/last/seg/prev = %d/%d/%d/%d, want 24/1/0/0", e.DataLen, e.LastSeg, e.SegIdx, e.PrevTS)
	}
	if want := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"; string(e.GetData()) != want {
		t.Errorf("data = %q, want the HTTP/2 client preface", e.GetData())
	}
	// The kernel zeroes every pad byte.
	for _, off := range []int{23, 46, 47, 67, 84, 85, 86, 87} {
		if raw[off] != 0 {
			t.Errorf("pad byte at offset %d = %#x, want 0", off, raw[off])
		}
	}
	got := e.String()
	if !gotlsPreamble.MatchString(got) {
		t.Fatalf("String() does not match the gotls preamble:\n%s", got)
	}
	if !strings.Contains(got, ", Type:READ, Last:1, Seg:0, Prev:0, ") {
		t.Errorf("String() preamble lacks Type:READ, Last:1, Seg:0, Prev:0:\n%s", got)
	}
	wantPre := "PID:1631632, TID:1631632, Comm:grpc-server, FD:2200154624, Tuple:[127.0.0.1]:34478->[127.0.0.1]:19200, " +
		"Type:READ, Last:1, Seg:0, Prev:0, TS:104096660187641, Len:24\nData:\n"
	if !strings.HasPrefix(got, wantPre) {
		t.Errorf("String() preamble =\n%q\nwant\n%q", got[:len(wantPre)], wantPre)
	}
	want := fmt.Sprintf("tcp:%d_recv_127.0.0.1:19200-127.0.0.1:%d", e.Pid, e.DstPort)
	if e.UUID() != want {
		t.Errorf("UUID() = %q, want %q", e.UUID(), want)
	}
}
