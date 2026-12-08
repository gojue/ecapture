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

package gnutls

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/gojue/ecapture/v2/internal/probe/base/handlers"
)

func TestEventDecodeFromBytes(t *testing.T) {
	var data [MaxDataSize]byte
	copy(data[:], "ECAPTURE_GNUTLS")
	var comm [TaskCommLen]byte
	copy(comm[:], "gnutls-client")

	sample := encodeFields(t,
		int64(DataTypeWrite), uint64(123), uint32(42), uint32(43),
		data, int32(len("ECAPTURE_GNUTLS")), comm,
	)
	sample = append(sample, 0xaa, 0xbb, 0xcc, 0xdd)

	event, err := (&gnutlsEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*Event)
	if string(got.GetData()) != "ECAPTURE_GNUTLS" {
		t.Fatalf("GetData() = %q", got.GetData())
	}
	if got.GetComm() != "gnutls-client" {
		t.Fatalf("GetComm() = %q", got.GetComm())
	}
	if got.PerfMonoNs() != 123 {
		t.Fatalf("PerfMonoNs() = %d", got.PerfMonoNs())
	}
}

func TestEventDecodeRejectsShortAndMalformedSamples(t *testing.T) {
	if err := (&Event{}).DecodeFromBytes(make([]byte, tlsDataEventSize-1)); err == nil {
		t.Fatal("short sample decoded without error")
	}

	var data [MaxDataSize]byte
	var comm [TaskCommLen]byte
	sample := encodeFields(t,
		int64(99), uint64(1), uint32(2), uint32(3), data, int32(MaxDataSize+1), comm,
	)
	if _, err := (&gnutlsEventDecoder{}).Decode(nil, sample); err == nil {
		t.Fatal("malformed sample decoded without error")
	}
}

func TestMasterSecretEventDecodeTLS13(t *testing.T) {
	var random [Ssl3RandomSize]byte
	var master [MasterSecretMaxLen]byte
	var early, clientHandshake, serverHandshake [EvpMaxMdSize]byte
	var clientTraffic, serverTraffic, exporter [EvpMaxMdSize]byte
	fillBytes(random[:], 1)
	fillBytes(early[:], 2)
	fillBytes(clientHandshake[:], 3)
	fillBytes(serverHandshake[:], 4)
	fillBytes(clientTraffic[:], 5)
	fillBytes(serverTraffic[:], 6)
	fillBytes(exporter[:], 7)

	sample := encodeFields(t,
		int32(GnuTLSTLS13), random, master, uint32(GnuTLSMACSHA384),
		early, clientHandshake, serverHandshake, clientTraffic, serverTraffic, exporter,
	)
	sample = append(sample, make([]byte, 8)...)

	event, err := (&masterSecretEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*MasterSecretEvent)
	if !got.IsTLS13() || got.GetTLS13SecretLength() != 48 {
		t.Fatalf("TLS 1.3 metadata = (%v, %d)", got.IsTLS13(), got.GetTLS13SecretLength())
	}
	if got.GetClientHandshakeTrafficSecret()[0] != 3 || got.GetServerHandshakeTrafficSecret()[0] != 4 {
		t.Fatal("handshake traffic secrets decoded at the wrong offsets")
	}
	var _ handlers.DirectTrafficSecretEvent = got
}

func TestMasterSecretEventRejectsShortSample(t *testing.T) {
	if err := (&MasterSecretEvent{}).DecodeFromBytes(make([]byte, masterSecretEventSize-1)); err == nil {
		t.Fatal("short master-secret sample decoded without error")
	}
}

func TestPacketEventDecode(t *testing.T) {
	payload := []byte{1, 2, 3, 4, 5}
	var comm [TaskCommLen]byte
	copy(comm[:], "gnutls-client")
	sample := encodeFields(t,
		uint64(100), uint32(10), comm, uint32(len(payload)), uint32(2), uint32(1), uint32(0), uint32(0), payload,
	)

	event, err := (&packetEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*PacketEvent)
	if !bytes.Equal(got.GetPacketData(), payload) {
		t.Fatalf("packet data = %v", got.GetPacketData())
	}
}

func TestPacketEventRejectsTruncatedPayload(t *testing.T) {
	var comm [TaskCommLen]byte
	sample := encodeFields(t,
		uint64(100), uint32(10), comm, uint32(100), uint32(2), uint32(1), uint32(0), uint32(0), []byte{1, 2},
	)
	if err := (&PacketEvent{}).DecodeFromBytes(sample); err == nil {
		t.Fatal("truncated packet decoded without error")
	}
}

func encodeFields(t *testing.T, fields ...any) []byte {
	t.Helper()
	var buf bytes.Buffer
	for _, field := range fields {
		if err := binary.Write(&buf, binary.LittleEndian, field); err != nil {
			t.Fatalf("binary.Write(%T): %v", field, err)
		}
	}
	return buf.Bytes()
}

func fillBytes(data []byte, value byte) {
	for i := range data {
		data[i] = value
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

func encodeGnuTLSDataSample(t testing.TB, payload []byte, dataLen int32) []byte {
	t.Helper()
	var data [MaxDataSize]byte
	copy(data[:], payload)
	var comm [TaskCommLen]byte
	copy(comm[:], "gnutls-cli")
	var buf bytes.Buffer
	for _, field := range []any{
		int64(DataTypeRead), uint64(77), uint32(10), uint32(11), data, dataLen, comm,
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

func TestGnuTLSDataEventDecodeAcceptsTrailingPadding(t *testing.T) {
	payload := []byte("HTTP/1.1 200 OK\r\n")
	sample := append(encodeGnuTLSDataSample(t, payload, int32(len(payload))), make([]byte, 8)...)

	event, err := (&gnutlsEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*Event)
	if !bytes.Equal(got.GetData(), payload) {
		t.Fatalf("GetData() = %q, want %q", got.GetData(), payload)
	}
	if got.DataType != DataTypeRead || got.Timestamp != 77 || got.Pid != 10 || got.Tid != 11 || got.GetComm() != "gnutls-cli" {
		t.Fatalf("header = (%d, %d, %d, %d, %q)", got.DataType, got.Timestamp, got.Pid, got.Tid, got.GetComm())
	}
}

func TestGnuTLSDataEventDecodeRejectsShort(t *testing.T) {
	sample := encodeGnuTLSDataSample(t, []byte("x"), 1)
	for _, n := range []int{0, offDataLen, tlsDataEventSize - 1} {
		if err := (&Event{}).DecodeFromBytes(sample[:n]); err == nil {
			t.Fatalf("DecodeFromBytes(%d bytes) succeeded, want error", n)
		}
	}
}

func TestGnuTLSDataEventDecodeRejectsDataLenOutOfRange(t *testing.T) {
	for _, dataLen := range []int32{-1, MaxDataSize + 1} {
		if err := (&Event{}).DecodeFromBytes(encodeGnuTLSDataSample(t, nil, dataLen)); err == nil {
			t.Fatalf("DecodeFromBytes(DataLen=%d) succeeded, want error", dataLen)
		}
	}
}

func TestGnuTLSDataEventDecodeRoundTripSmallPayload(t *testing.T) {
	// Wire bytes after DataLen are non-zero garbage; they must not leak.
	sample := encodeGnuTLSDataSample(t, bytes.Repeat([]byte{0xee}, MaxDataSize), 4)
	copy(sample[offData:], "ABCD")

	event := &Event{}
	fillBytes(event.Data[:], 0x55) // stale content from a reused struct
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

func BenchmarkTLSDataEventDecode(b *testing.B) {
	sample := encodeGnuTLSDataSample(b, bytes.Repeat([]byte{'a'}, MaxDataSize), MaxDataSize)
	decoder := &gnutlsEventDecoder{}
	b.ReportAllocs()
	b.SetBytes(MaxDataSize)
	b.ResetTimer()
	for range b.N {
		if _, err := decoder.Decode(nil, sample); err != nil {
			b.Fatal(err)
		}
	}
}
