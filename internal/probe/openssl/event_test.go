// Copyright 2022 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package openssl

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/domain"
)

func TestEvent_DecodeFromBytes(t *testing.T) {
	// Create a test event in binary format
	buf := new(bytes.Buffer)
	var err error
	// Write test data in the same order as the struct
	err = binary.Write(buf, binary.LittleEndian, int64(DataTypeWrite))          // DataType
	err = binary.Write(buf, binary.LittleEndian, uint64(time.Now().UnixNano())) // Timestamp
	err = binary.Write(buf, binary.LittleEndian, uint32(1234))                  // Pid
	err = binary.Write(buf, binary.LittleEndian, uint32(5678))                  // Tid

	// Write data array
	data := [MaxDataSize]byte{}
	copy(data[:], []byte("GET / HTTP/1.1\r\n"))
	err = binary.Write(buf, binary.LittleEndian, data)

	err = binary.Write(buf, binary.LittleEndian, int32(16)) // DataLen

	// Write comm
	comm := [16]byte{}
	copy(comm[:], []byte("curl"))
	err = binary.Write(buf, binary.LittleEndian, comm)

	err = binary.Write(buf, binary.LittleEndian, uint32(3))  // Fd
	err = binary.Write(buf, binary.LittleEndian, int32(771)) // Version (TLS 1.2)
	err = binary.Write(buf, binary.LittleEndian, uint32(0))  // BioType
	if err != nil {
		t.Fatalf("binary.Write failed: %v", err)
		return
	}
	// Decode the event
	event := &Event{}
	err = event.DecodeFromBytes(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeFromBytes failed: %v", err)
		return
	}

	// Verify fields
	if event.DataType != DataTypeWrite {
		t.Errorf("DataType = %d, want %d", event.DataType, DataTypeWrite)
		return
	}
	if event.Pid != 1234 {
		t.Errorf("Pid = %d, want 1234", event.Pid)
		return
	}
	if event.Tid != 5678 {
		t.Errorf("Tid = %d, want 5678", event.Tid)
		return
	}
	if event.DataLen != 16 {
		t.Errorf("DataLen = %d, want 16", event.DataLen)
		return
	}
	if event.Fd != 3 {
		t.Errorf("Fd = %d, want 3", event.Fd)
		return
	}
	if event.Version != 771 {
		t.Errorf("Version = %d, want 771", event.Version)
		return
	}

	dataStr := string(event.GetData())
	if !strings.Contains(dataStr, "GET / HTTP/1.1") {
		t.Errorf("Data does not contain expected string, got: %s", dataStr)
		return
	}
}

func TestEvent_String(t *testing.T) {
	event := &Event{
		DataType:  DataTypeWrite,
		Timestamp: uint64(time.Now().UnixNano()),
		Pid:       1234,
		Tid:       5678,
		DataLen:   16,
		Fd:        3,
		Version:   771,
	}
	copy(event.Comm[:], []byte("curl"))
	copy(event.Data[:], []byte("GET / HTTP/1.1\r\n"))

	str := event.String()
	if !strings.Contains(str, "PID:1234") {
		t.Errorf("String() should contain PID, got: %s", str)
	}
	if !strings.Contains(str, "WRITE") {
		t.Errorf("String() should contain WRITE, got: %s", str)
	}
	if !strings.Contains(str, "GET / HTTP/1.1") {
		t.Errorf("String() should contain data, got: %s", str)
	}
}

func TestEvent_String_Read(t *testing.T) {
	event := &Event{
		DataType:  DataTypeRead,
		Timestamp: uint64(time.Now().UnixNano()),
		Pid:       1234,
		Tid:       5678,
		DataLen:   20,
		Fd:        3,
	}
	copy(event.Comm[:], []byte("curl"))
	copy(event.Data[:], []byte("HTTP/1.1 200 OK\r\n\r\n"))

	str := event.String()
	if !strings.Contains(str, "READ") {
		t.Errorf("String() should contain READ for read events, got: %s", str)
	}
}

func TestEvent_StringHex(t *testing.T) {
	event := &Event{
		DataType:  DataTypeWrite,
		Timestamp: uint64(time.Now().UnixNano()),
		Pid:       1234,
		DataLen:   4,
	}
	copy(event.Data[:], []byte("test"))

	hex := event.StringHex()
	if !strings.Contains(hex, "hex") {
		t.Errorf("StringHex() should contain 'hex', got: %s", hex)
	}
	// Check for hex representation of "test"
	if !strings.Contains(hex, "74657374") {
		t.Errorf("StringHex() should contain hex of 'test', got: %s", hex)
	}
}

func TestEvent_Clone(t *testing.T) {
	original := &Event{
		Pid:      1234,
		DataType: DataTypeWrite,
		DataLen:  10,
	}
	copy(original.Data[:], []byte("test data"))

	cloned := original.Clone()
	if cloned == nil {
		t.Fatal("Clone() returned nil")
		return
	}

	clonedEvent, ok := cloned.(*Event)
	if !ok {
		t.Fatal("Clone() did not return an Event")
		return
	}

	if clonedEvent.Pid != original.Pid {
		t.Error("Clone() did not copy Pid correctly")
	}
	if clonedEvent.DataLen != original.DataLen {
		t.Error("Clone() did not copy DataLen correctly")
	}
}

func TestEvent_Type(t *testing.T) {
	event := &Event{}
	if event.Type() != domain.EventTypeOutput {
		t.Errorf("Type() = %v, want %v", event.Type(), domain.EventTypeOutput)
	}
}

func TestEvent_UUID(t *testing.T) {
	event := &Event{
		Pid:       1234,
		Tid:       5678,
		Timestamp: 9999,
	}
	uuid := event.UUID()
	if uuid == "" {
		t.Error("UUID() returned empty string")
	}
	if !strings.Contains(uuid, "1234") {
		t.Errorf("UUID() should contain PID, got: %s", uuid)
	}
}

func TestEvent_Validate(t *testing.T) {
	tests := []struct {
		name    string
		event   *Event
		wantErr bool
	}{
		{
			name: "Valid write event",
			event: &Event{
				DataType: DataTypeWrite,
				DataLen:  100,
			},
			wantErr: false,
		},
		{
			name: "Valid read event",
			event: &Event{
				DataType: DataTypeRead,
				DataLen:  100,
			},
			wantErr: false,
		},
		{
			name: "Invalid data length (negative)",
			event: &Event{
				DataType: DataTypeWrite,
				DataLen:  -1,
			},
			wantErr: true,
		},
		{
			name: "Invalid data length (too large)",
			event: &Event{
				DataType: DataTypeWrite,
				DataLen:  MaxDataSize + 1,
			},
			wantErr: true,
		},
		{
			name: "Invalid data type",
			event: &Event{
				DataType: 99,
				DataLen:  100,
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.event.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestEvent_GetPid(t *testing.T) {
	event := &Event{Pid: 1234}
	if event.GetPid() != 1234 {
		t.Errorf("GetPid() = %d, want 1234", event.GetPid())
	}
}

func TestEvent_GetComm(t *testing.T) {
	event := &Event{}
	copy(event.Comm[:], []byte("test-proc"))

	comm := event.GetComm()
	if comm != "test-proc" {
		t.Errorf("GetComm() = %s, want test-proc", comm)
	}
}

func TestEvent_GetData(t *testing.T) {
	event := &Event{
		DataLen: 10,
	}
	copy(event.Data[:], []byte("test data more"))

	data := event.GetData()
	if len(data) != 10 {
		t.Errorf("GetData() length = %d, want 10", len(data))
	}
	if string(data) != "test data " {
		t.Errorf("GetData() = %s, want 'test data '", string(data))
	}
}

func TestEvent_GetDataLen(t *testing.T) {
	event := &Event{DataLen: 100}
	if event.GetDataLen() != 100 {
		t.Errorf("GetDataLen() = %d, want 100", event.GetDataLen())
	}

	// Test negative length
	event.DataLen = -1
	if event.GetDataLen() != 0 {
		t.Errorf("GetDataLen() with negative length = %d, want 0", event.GetDataLen())
	}
}

func TestEvent_GetTimestamp(t *testing.T) {
	ts := uint64(time.Now().UnixNano())
	event := &Event{Timestamp: ts}
	if event.GetTimestamp() != ts {
		t.Errorf("GetTimestamp() = %d, want %d", event.GetTimestamp(), ts)
	}
}

func TestEvent_IsRead(t *testing.T) {
	readEvent := &Event{DataType: DataTypeRead}
	if !readEvent.IsRead() {
		t.Error("IsRead() should return true for read events")
	}

	writeEvent := &Event{DataType: DataTypeWrite}
	if writeEvent.IsRead() {
		t.Error("IsRead() should return false for write events")
	}
}

func Test_commToString(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{
			name: "Null-terminated string",
			data: []byte{'t', 'e', 's', 't', 0, 0, 0},
			want: "test",
		},
		{
			name: "No null terminator",
			data: []byte{'t', 'e', 's', 't'},
			want: "test",
		},
		{
			name: "Empty array",
			data: []byte{},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := commToString(tt.data)
			if got != tt.want {
				t.Errorf("commToString() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPacketProcessABIAndClone(t *testing.T) {
	args := []byte("tool\x00two words\x00\x00")
	offset := 48 + len(args)
	sample := make([]byte, offset+64+7) // perf padding is not argv or packet data
	binary.LittleEndian.PutUint64(sample, 123)
	binary.LittleEndian.PutUint32(sample[8:], 4242)
	copy(sample[12:28], "pid-client")
	binary.LittleEndian.PutUint32(sample[28:], 64)
	binary.LittleEndian.PutUint32(sample[32:], 2)
	binary.LittleEndian.PutUint32(sample[36:], 1)
	binary.LittleEndian.PutUint32(sample[40:], uint32(len(args)))
	copy(sample[48:], args)
	sample[offset] = 0x7f
	var event PacketEvent
	if err := event.DecodeFromBytes(sample); err != nil {
		t.Fatal(err)
	}
	clone := event.Clone().(*PacketEvent)
	sample[offset] = 0
	event.PacketData[0] = 0
	event.ProcessArgs[0] = '!'
	if clone.GetPid() != 4242 || clone.GetComm() != "pid-client" || clone.GetProcessEndpoint() != 1 || len(clone.PacketData) != 64 || clone.PacketData[0] != 0x7f || string(clone.GetProcessArgs()) != string(args) || clone.GetProcessArgsTruncated() {
		t.Fatal("lost process fields or aliased bytes")
	}
	for _, size := range []int{0, 39, 47, 48, offset + 63} {
		if err := (&PacketEvent{}).DecodeFromBytes(sample[:size]); err == nil {
			t.Fatalf("accepted short sample %d", size)
		}
	}
	clear(sample[8:28])
	binary.LittleEndian.PutUint32(sample[36:], 0)
	sample[offset] = 0x7f
	if err := event.DecodeFromBytes(sample); err != nil {
		t.Fatal(err)
	}
	if event.GetPid() != 0 || event.GetComm() != "" || event.GetProcessArgs() != nil || event.GetProcessArgsTruncated() || event.PacketData[0] != 0x7f {
		t.Fatal("unknown process retained stale metadata")
	}
	binary.LittleEndian.PutUint32(sample[28:], ^uint32(0))
	if err := event.DecodeFromBytes(sample); err == nil {
		t.Fatal("accepted oversized packet")
	}
	for _, truncated := range []uint32{0, 1} {
		sample = make([]byte, 48+256+1+7)
		binary.LittleEndian.PutUint32(sample[8:], 4242)
		binary.LittleEndian.PutUint32(sample[28:], 1)
		binary.LittleEndian.PutUint32(sample[36:], 1)
		binary.LittleEndian.PutUint32(sample[40:], 256)
		binary.LittleEndian.PutUint32(sample[44:], truncated)
		for i := 48; i < 304; i++ {
			sample[i] = 'x'
		}
		if truncated == 0 {
			sample[303] = 0
		}
		sample[304] = 0x7f
		if err := event.DecodeFromBytes(sample); err != nil {
			t.Fatal(err)
		}
		if len(event.ProcessArgs) != 256 || event.GetProcessArgsTruncated() != (truncated != 0) || event.PacketData[0] != 0x7f {
			t.Fatal("argv limit shifted payload or lost truncation")
		}
		binary.LittleEndian.PutUint32(sample[40:], 257)
		if err := event.DecodeFromBytes(sample); err == nil {
			t.Fatal("accepted oversized argv")
		}
		binary.LittleEndian.PutUint32(sample[40:], 256)
		binary.LittleEndian.PutUint32(sample[44:], 2)
		if err := event.DecodeFromBytes(sample); err == nil {
			t.Fatal("accepted unknown argv flag")
		}
	}
}

func TestEvent_StringHexMonotonicTimestamp(t *testing.T) {
	before := time.Now().Add(-time.Second)
	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		t.Fatal(err)
	}
	event := &Event{Timestamp: uint64(mono.Nano())}
	output := event.StringHex()
	prefix, _, ok := strings.Cut(output, "]")
	if !ok {
		t.Fatalf("missing timestamp in %q", output)
	}
	stamp, err := time.ParseInLocation("2006-01-02 15:04:05.000", strings.TrimPrefix(prefix, "["), time.Local)
	if err != nil {
		t.Fatal(err)
	}
	if stamp.Before(before) || stamp.After(time.Now()) {
		t.Fatalf("monotonic timestamp rendered outside current wall time: %s", prefix)
	}
}

// encodeTLSDataSample serializes struct ssl_data_event_t field by field with
// binary.Write, independently of the decoder's offset constants.
func encodeTLSDataSample(t *testing.T, payload []byte, dataLen int32) []byte {
	t.Helper()
	var data [MaxDataSize]byte
	copy(data[:], payload)
	var comm [TaskCommLen]byte
	copy(comm[:], "curl")
	var buf bytes.Buffer
	for _, field := range []any{
		int64(DataTypeRead), uint64(42), uint32(1234), uint32(5678),
		data, dataLen, comm, uint32(9), int32(Tls13Version), uint32(3),
	} {
		if err := binary.Write(&buf, binary.LittleEndian, field); err != nil {
			t.Fatalf("binary.Write(%T): %v", field, err)
		}
	}
	if buf.Len() != tlsDataEventSize {
		t.Fatalf("encoded sample = %d bytes, want %d", buf.Len(), tlsDataEventSize)
	}
	return buf.Bytes()
}

func TestTLSDataEventDecodeAcceptsTrailingPadding(t *testing.T) {
	payload := []byte("HTTP/1.1 200 OK\r\n")
	sample := append(encodeTLSDataSample(t, payload, int32(len(payload))), make([]byte, 8)...)

	event, err := (&tlsEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*Event)
	if !bytes.Equal(got.GetData(), payload) {
		t.Fatalf("GetData() = %q, want %q", got.GetData(), payload)
	}
	if got.DataType != DataTypeRead || got.Timestamp != 42 || got.Pid != 1234 || got.Tid != 5678 {
		t.Fatalf("header = (%d, %d, %d, %d)", got.DataType, got.Timestamp, got.Pid, got.Tid)
	}
	if got.GetComm() != "curl" || got.Fd != 9 || got.Version != Tls13Version || got.BioType != 3 {
		t.Fatalf("trailer = (%q, %d, %d, %d)", got.GetComm(), got.Fd, got.Version, got.BioType)
	}
}

func TestTLSDataEventDecodeRejectsShort(t *testing.T) {
	sample := encodeTLSDataSample(t, []byte("x"), 1)
	for _, n := range []int{0, offDataLen, tlsDataEventSize - 1} {
		if err := (&Event{}).DecodeFromBytes(sample[:n]); err == nil {
			t.Fatalf("DecodeFromBytes(%d bytes) succeeded, want error", n)
		}
	}
}

func TestTLSDataEventDecodeRejectsDataLenOutOfRange(t *testing.T) {
	for _, dataLen := range []int32{-1, MaxDataSize + 1} {
		sample := encodeTLSDataSample(t, nil, dataLen)
		if err := (&Event{}).DecodeFromBytes(sample); err == nil {
			t.Fatalf("DecodeFromBytes(DataLen=%d) succeeded, want error", dataLen)
		}
	}
	if err := (&Event{}).DecodeFromBytes(encodeTLSDataSample(t, nil, MaxDataSize)); err != nil {
		t.Fatalf("DecodeFromBytes(DataLen=MaxDataSize) error = %v", err)
	}
}

func TestTLSDataEventDecodeRoundTripSmallPayload(t *testing.T) {
	// Bytes after DataLen in the wire buffer are non-zero garbage; they must
	// not leak into Event.Data.
	sample := encodeTLSDataSample(t, bytes.Repeat([]byte{0xee}, MaxDataSize), 4)
	copy(sample[offData:], "ABCD")

	event := &Event{}
	for i := range event.Data {
		event.Data[i] = 0x55 // stale content from a reused struct
	}
	if err := event.DecodeFromBytes(sample); err != nil {
		t.Fatalf("DecodeFromBytes() error = %v", err)
	}
	if string(event.GetData()) != "ABCD" {
		t.Fatalf("GetData() = %q, want ABCD", event.GetData())
	}
	for i := 4; i < MaxDataSize; i++ {
		if event.Data[i] != 0 {
			t.Fatalf("Data[%d] = %#x, want 0", i, event.Data[i])
		}
	}
}
