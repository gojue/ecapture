// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tcp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"time"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
)

const (
	// MaxDataSize is the largest payload one event carries (the gotls segment size,
	// MAX_DATA_SIZE_OPENSSL); a larger send/recv is split into several events
	// numbered by Seg, the last one flagged by Last.
	MaxDataSize = 16 * 1024

	// eventHeaderSize is the size of struct tcp_event before data[].
	eventHeaderSize = 96

	eventTypeSend = 0 // TCP_EVENT_TYPE_SEND, printed as Type:WRITE
	eventTypeRecv = 1 // TCP_EVENT_TYPE_RECV, printed as Type:READ

	defaultTuple = "0.0.0.0:0-0.0.0.0:0"
)

// Event is one tcp_sendmsg/tcp_recvmsg payload segment. It matches struct
// tcp_event in kern/tcp_kern.c, whose layout is that of struct go_tls_event
// (kern/gotls_kern.c), so String() prints the gotls text preamble unchanged.
//
// Unlike gotls, a send/recv may cover several iovecs, and segments never span an
// iovec boundary: a non-final segment can be shorter than MaxDataSize. Seg is
// contiguous across iovecs and Last:1 marks exactly the segment that ends the
// call, so consumers must find write boundaries by Last/Seg, never by segment size.
//
//	u64 ts_ns;           // offset 0,  size 8
//	u32 pid;             // offset 8,  size 4
//	u32 tid;             // offset 12, size 4
//	s32 data_len;        // offset 16, size 4
//	u8  event_type;      // offset 20, size 1 (0=send/WRITE, 1=recv/READ)
//	u8  last_seg;        // offset 21, size 1 (1: this event ends its hooked call)
//	u8  seg_idx;         // offset 22, size 1 (segment index within its hooked call)
//	u8  pad;             // offset 23, size 1
//	u32 fd;              // offset 24, size 4 (low 32 bits of the struct sock pointer)
//	u8  src_ip[16];      // offset 28, size 16 (local address)
//	u16 src_port;        // offset 44, size 2 (local port, host byte order)
//	u16 pad2;            // offset 46, size 2
//	u8  dst_ip[16];      // offset 48, size 16 (remote address)
//	u16 dst_port;        // offset 64, size 2 (remote port, host byte order)
//	u8  ip_version;      // offset 66, size 1 (4=IPv4, 6=IPv6)
//	u8  pad3;            // offset 67, size 1
//	char comm[16];       // offset 68, size 16
//	u32 pad4;            // offset 84, size 4
//	u64 prev_ts;         // offset 88, size 8 (TS of the previous call on this socket and direction)
//	char data[...];      // offset 96, data_len bytes
type Event struct {
	Timestamp uint64 `json:"timestamp"`
	// BpfMonoNs is bpf_ktime_get_ns from the wire (same as Timestamp until the zero
	// fallback replaces the display time).
	BpfMonoNs uint64 `json:"-"`
	Pid       uint32 `json:"pid"`
	Tid       uint32 `json:"tid"`
	DataLen   int32  `json:"dataLen"`
	EventType uint8  `json:"eventType"`
	LastSeg   uint8  `json:"lastSeg"`
	SegIdx    uint8  `json:"segIdx"`
	pad       [1]byte
	Fd        uint32   `json:"fd"`
	SrcIP     [16]byte `json:"srcIP"`
	SrcPort   uint16   `json:"srcPort"`
	pad2      [2]byte
	DstIP     [16]byte `json:"dstIP"`
	DstPort   uint16   `json:"dstPort"`
	IPVersion uint8    `json:"ipVersion"`
	pad3      uint8
	Comm      [16]byte `json:"comm"`
	pad4      [4]byte
	PrevTS    uint64 `json:"prevTs"`
	Data      []byte `json:"data"`
	Tuple     string `json:"tuple"`
}

// DecodeFromBytes deserializes the event from raw eBPF data. Only data_len bytes
// of data[] are read; any bytes after them in the record are ignored.
func (e *Event) DecodeFromBytes(data []byte) error {
	buf := bytes.NewBuffer(data)
	for _, f := range []struct {
		name string
		v    any
	}{
		{"tcp.Timestamp", &e.Timestamp},
		{"tcp.Pid", &e.Pid},
		{"tcp.Tid", &e.Tid},
		{"tcp.DataLen", &e.DataLen},
		{"tcp.EventType", &e.EventType},
		{"tcp.LastSeg", &e.LastSeg},
		{"tcp.SegIdx", &e.SegIdx},
		{"tcp.pad", &e.pad},
		{"tcp.Fd", &e.Fd},
		{"tcp.SrcIP", &e.SrcIP},
		{"tcp.SrcPort", &e.SrcPort},
		{"tcp.pad2", &e.pad2},
		{"tcp.DstIP", &e.DstIP},
		{"tcp.DstPort", &e.DstPort},
		{"tcp.IPVersion", &e.IPVersion},
		{"tcp.pad3", &e.pad3},
		{"tcp.Comm", &e.Comm},
		{"tcp.pad4", &e.pad4},
		{"tcp.PrevTS", &e.PrevTS},
	} {
		if err := binary.Read(buf, binary.LittleEndian, f.v); err != nil {
			return errors.NewEventDecodeError(f.name, err)
		}
	}
	e.BpfMonoNs = e.Timestamp

	if e.DataLen > 0 {
		if remaining := buf.Len(); uint64(remaining) < uint64(e.DataLen) {
			return errors.NewEventDecodeError("tcp.DataLen", fmt.Errorf("data length %d exceeds remaining buffer %d", e.DataLen, remaining))
		}
		if uint64(e.DataLen) > uint64(MaxDataSize) {
			return errors.NewEventDecodeError("tcp.DataLen", fmt.Errorf("data length %d exceeds maximum allowed %d", e.DataLen, MaxDataSize))
		}
		e.Data = make([]byte, int(e.DataLen))
		if _, err := buf.Read(e.Data); err != nil {
			return errors.NewEventDecodeError("tcp.Data", err)
		}
	} else {
		e.DataLen = 0
		e.Data = nil
	}

	if e.Timestamp == 0 {
		e.Timestamp = uint64(time.Now().UnixNano())
	}
	e.Tuple = ""
	e.GetTuple()
	return nil
}

// PerfMonoNs implements domain.MonoNsEvent (bpf monotonic time on the wire), so
// --perf-reorder can order tcp events.
func (e *Event) PerfMonoNs() uint64 {
	return e.BpfMonoNs
}

// IsRead reports whether this is a tcp_recvmsg event.
func (e *Event) IsRead() bool {
	return e.EventType == eventTypeRecv
}

// GetData returns the payload.
func (e *Event) GetData() []byte {
	n := int(e.DataLen)
	if n < 0 {
		n = 0
	}
	if n > len(e.Data) {
		n = len(e.Data)
	}
	return e.Data[:n]
}

// GetTuple returns the connection tuple in the gotls "[ip]:port->[ip]:port" form,
// oriented by direction: local->remote for sends, remote->local for receives.
// The result is cached in e.Tuple.
func (e *Event) GetTuple() string {
	if e.Tuple != "" {
		return e.Tuple
	}
	if e.IPVersion != 4 && e.IPVersion != 6 {
		e.Tuple = defaultTuple
		return e.Tuple
	}
	localIP, remoteIP := ipToString(e.SrcIP, e.IPVersion), ipToString(e.DstIP, e.IPVersion)
	if e.IsRead() {
		e.Tuple = fmt.Sprintf("[%s]:%d->[%s]:%d", remoteIP, e.DstPort, localIP, e.SrcPort)
	} else {
		e.Tuple = fmt.Sprintf("[%s]:%d->[%s]:%d", localIP, e.SrcPort, remoteIP, e.DstPort)
	}
	return e.Tuple
}

func commToString(comm []byte) string {
	if i := bytes.IndexByte(comm, 0); i >= 0 {
		return string(comm[:i])
	}
	return string(comm)
}

func ipToString(ip [16]byte, version uint8) string {
	switch version {
	case 4:
		return net.IP(ip[:4]).String()
	case 6:
		return net.IP(ip[:]).String()
	default:
		return ""
	}
}

func (e *Event) direction() string {
	if e.IsRead() {
		return "READ"
	}
	return "WRITE"
}

// String returns the gotls text preamble followed by the payload. The format is
// copied from gotls's GoTLSDataEvent.String so tcap parses both modules' output
// with one parser; see there for the meaning of Last, Seg, Prev and TS.
func (e *Event) String() string {
	return fmt.Sprintf("PID:%d, TID:%d, Comm:%s, FD:%d, Tuple:%s, Type:%s, Last:%d, Seg:%d, Prev:%d, TS:%d, Len:%d\nData:\n%s",
		e.Pid, e.Tid, commToString(e.Comm[:]), e.Fd, e.GetTuple(), e.direction(), e.LastSeg, e.SegIdx, e.PrevTS, e.BpfMonoNs, e.DataLen, string(e.GetData()))
}

// StringHex is String with the payload hex-encoded.
func (e *Event) StringHex() string {
	return fmt.Sprintf("PID:%d, TID:%d, Comm:%s, FD:%d, Tuple:%s, Type:%s, Last:%d, Seg:%d, Prev:%d, TS:%d, Len:%d\nData(hex):\n%x",
		e.Pid, e.Tid, commToString(e.Comm[:]), e.Fd, e.GetTuple(), e.direction(), e.LastSeg, e.SegIdx, e.PrevTS, e.BpfMonoNs, e.DataLen, e.GetData())
}

// Clone creates a new empty instance of the event.
func (e *Event) Clone() domain.Event {
	return &Event{}
}

// Type returns the event type (payload output, as for gotls).
func (e *Event) Type() domain.EventType {
	return domain.EventTypeOutput
}

// UUID identifies the event's stream: one per process, direction and connection.
// The local (ephemeral) port is part of it, so a struct sock reused for a new
// connection never merges two connections' payloads.
func (e *Event) UUID() string {
	dir := "send"
	if e.IsRead() {
		dir = "recv"
	}
	return fmt.Sprintf("tcp:%d_%s_%s:%d-%s:%d", e.Pid, dir,
		ipToString(e.SrcIP, e.IPVersion), e.SrcPort, ipToString(e.DstIP, e.IPVersion), e.DstPort)
}

// Validate checks the payload length.
func (e *Event) Validate() error {
	if e.DataLen > MaxDataSize {
		return fmt.Errorf("data length %d exceeds maximum %d", e.DataLen, MaxDataSize)
	}
	if e.DataLen < 0 {
		return fmt.Errorf("data length %d is negative", e.DataLen)
	}
	return nil
}
