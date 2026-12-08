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

package nspr

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func encodeNSPRDataSample(t testing.TB, payload []byte, dataLen int32) []byte {
	t.Helper()
	var data [MaxDataSize]byte
	copy(data[:], payload)
	var comm [TaskCommLen]byte
	copy(comm[:], "firefox")
	var buf bytes.Buffer
	for _, field := range []any{
		int64(DataTypeWrite), uint64(88), uint32(20), uint32(21), data, dataLen, comm,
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

func TestNSPRDataEventDecodeAcceptsTrailingPadding(t *testing.T) {
	payload := []byte("GET / HTTP/1.1\r\n")
	sample := append(encodeNSPRDataSample(t, payload, int32(len(payload))), make([]byte, 8)...)

	event, err := (&nsprEventDecoder{}).Decode(nil, sample)
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}
	got := event.(*TLSDataEvent)
	if !bytes.Equal(got.GetData(), payload) {
		t.Fatalf("GetData() = %q, want %q", got.GetData(), payload)
	}
	if got.DataType != DataTypeWrite || got.Timestamp != 88 || got.PID != 20 || got.TID != 21 || got.GetComm() != "firefox" {
		t.Fatalf("header = (%d, %d, %d, %d, %q)", got.DataType, got.Timestamp, got.PID, got.TID, got.GetComm())
	}
}

func TestNSPRDataEventDecodeRejectsShort(t *testing.T) {
	sample := encodeNSPRDataSample(t, []byte("x"), 1)
	for _, n := range []int{0, offDataLen, tlsDataEventSize - 1} {
		if err := (&TLSDataEvent{}).DecodeFromBytes(sample[:n]); err == nil {
			t.Fatalf("DecodeFromBytes(%d bytes) succeeded, want error", n)
		}
	}
}

func TestNSPRDataEventDecodeRejectsDataLenOutOfRange(t *testing.T) {
	for _, dataLen := range []int32{-1, MaxDataSize + 1} {
		if err := (&TLSDataEvent{}).DecodeFromBytes(encodeNSPRDataSample(t, nil, dataLen)); err == nil {
			t.Fatalf("DecodeFromBytes(DataLen=%d) succeeded, want error", dataLen)
		}
	}
}

func TestNSPRDataEventDecodeRoundTripSmallPayload(t *testing.T) {
	// Wire bytes after DataLen are non-zero garbage; they must not leak.
	sample := encodeNSPRDataSample(t, bytes.Repeat([]byte{0xee}, MaxDataSize), 4)
	copy(sample[offData:], "ABCD")

	event := &TLSDataEvent{}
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

func BenchmarkTLSDataEventDecode(b *testing.B) {
	sample := encodeNSPRDataSample(b, bytes.Repeat([]byte{'a'}, MaxDataSize), MaxDataSize)
	decoder := &nsprEventDecoder{}
	b.ReportAllocs()
	b.SetBytes(MaxDataSize)
	b.ResetTimer()
	for range b.N {
		if _, err := decoder.Decode(nil, sample); err != nil {
			b.Fatal(err)
		}
	}
}
