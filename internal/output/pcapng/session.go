// Copyright 2024 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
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

package pcapng

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	stderrors "errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/internal/errors"
	lger "github.com/gojue/ecapture/v2/internal/logger"
	"github.com/gojue/ecapture/v2/internal/output/writers"
)

var ErrQueueFull = stderrors.New("pcapng subscription queue is full")

// ErrIncompleteCapture is the cause of the error Close returns for a local
// capture whose full packet queue dropped packets. The stream written so far
// is valid, but it does not hold every captured packet.
var ErrIncompleteCapture = stderrors.New("pcapng capture is incomplete")

type TcPacket struct {
	ci            gopacket.CaptureInfo
	data          []byte
	args          []byte
	argsTruncated bool
}

const (
	pcapFlushInterval = 2 * time.Second
	dsbGracePeriod    = 3 * time.Second

	// defaultCaptureQueueBytes bounds the packets a local capture session has
	// accepted but not yet handed to its sink: the pending queue plus the batch
	// held for the DSB grace period or blocked in a slow sink. Each packet is
	// charged its data, argv and packetOverhead. A full queue drops new packets
	// instead of growing memory without limit; DSBs are never dropped. Close
	// reports the drops as ErrIncompleteCapture.
	defaultCaptureQueueBytes = 256 << 20
	packetOverhead           = 128
	dropLogInterval          = time.Second
)

// Session serializes packets and TLS secrets into one ordered pcapng stream.
type Session struct {
	encoder   *pcapgo.NgWriter
	sink      writers.ByteSink
	ctx       context.Context
	ctxCancel context.CancelFunc

	tcPackets []*TcPacket

	// WritePacket must not discard a burst merely because the run loop is
	// flushing the previous batch to disk. Keep a short critical section in the
	// perf-reader path and wake the run loop through a coalescing notification
	// instead of using a bounded packet channel. Memory is still bounded:
	// maxBufferedBytes rejects records for a network subscriber, and
	// captureQueueBytes drops packets for a local capture whose sink cannot
	// keep up.
	queueMu          sync.Mutex
	pendingPackets   []*TcPacket
	pendingKeylogs   [][]byte
	maxBufferedBytes int // Nonzero only for per-subscriber sessions.
	bufferedBytes    int
	queueReady       chan struct{}
	keylogFlush      chan chan error
	streamFlush      chan chan error
	stopped          bool

	// Local capture bound; zero leaves hand-built sessions unbounded.
	captureQueueBytes int
	queuedPacketBytes int
	droppedPackets    uint64
	dropsSinceLog     uint64
	lastDropLog       time.Time

	serveDone   chan struct{}
	packetCount int
	closeMu     sync.Mutex
	isClosed    bool
	closeErr    error
	serveErrMu  sync.Mutex
	serveErr    error
	logger      *lger.Logger
}

// InterfaceLinkType reports the framing seen by TC. SIOCGIFHWADDR returns
// the ARPHRD type even for devices without a hardware address. Keep the
// historical Ethernet framing for loopback, unknown or unavailable devices.
func InterfaceLinkType(name string) layers.LinkType {
	req, err := unix.NewIfreq(name)
	if err != nil {
		return layers.LinkTypeEthernet
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return layers.LinkTypeEthernet
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFHWADDR, req); err != nil {
		return layers.LinkTypeEthernet
	}
	return linkTypeForARPHRD(req.Uint16())
}

func linkTypeForARPHRD(hardware uint16) layers.LinkType {
	switch hardware {
	case unix.ARPHRD_NONE, unix.ARPHRD_RAWIP, unix.ARPHRD_PPP:
		return layers.LinkTypeRaw
	default:
		return layers.LinkTypeEthernet
	}
}

// NewSession creates a stateful pcapng encoding session over sink.
func NewSession(sink writers.ByteSink, snaplen uint32, ifName, filter string, logger *lger.Logger) (*Session, error) {
	return newSession(sink, snaplen, ifName, filter, logger, pcapFlushInterval, dsbGracePeriod, 0)
}

// NewLowLatencySession emits packet batches without a fixed DSB grace period.
// Consumers must handle DSBs that arrive after the encrypted packets.
func NewLowLatencySession(sink writers.ByteSink, snaplen uint32, ifName, filter string, logger *lger.Logger) (*Session, error) {
	return newSession(sink, snaplen, ifName, filter, logger, 50*time.Millisecond, 0, 0)
}

// NewSubscriptionSession bounds memory retained by an individual network
// subscriber, including packets already moved from the queue to an encoder
// batch, and rejects a record that does not fit with ErrQueueFull. Local
// capture sessions instead drop new packets beyond defaultCaptureQueueBytes.
func NewSubscriptionSession(sink writers.ByteSink, snaplen uint32, ifName, filter string, logger *lger.Logger, maxBytes int) (*Session, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("subscription queue limit must be positive")
	}
	// Keep one tick of lookahead within the usual 50 ms flush interval.
	return newSession(sink, snaplen, ifName, filter, logger, 25*time.Millisecond, 0, maxBytes)
}

func newSession(sink writers.ByteSink, snaplen uint32, ifName, filter string, logger *lger.Logger, flushInterval, gracePeriod time.Duration, maxBytes int) (*Session, error) {
	if sink == nil {
		return nil, fmt.Errorf("pcapng sink cannot be nil")
	}

	// ecapture.lua decodes the process trailer appended to packet bytes.
	pcapOption := pcapgo.NgWriterOptions{
		SectionInfo: pcapgo.NgSectionInfo{
			Hardware:    "eCapture (旁观者) Hardware",
			OS:          "Linux/Android",
			Application: "ecapture.lua",
			Comment:     "see https://ecapture.cc for more information. CFC4N <cfc4n.cs@gmail.com>",
		},
	}
	// Every packet refers to IDB 0. Extra IDBs with unrelated link types
	// prevent single-link readers such as libpcap from opening the stream.
	ngIface := pcapgo.NgInterface{
		Name:       ifName,
		Comment:    "eCapture (旁观者): github.com/gojue/ecapture",
		Filter:     filter,
		LinkType:   InterfaceLinkType(ifName),
		SnapLength: snaplen,
	}

	encoder, err := pcapgo.NewNgWriterInterface(sink, ngIface, pcapOption)
	if err != nil {
		return nil, err
	}

	// Flush the header
	err = encoder.Flush()
	if err != nil {
		return nil, err
	}
	if err := sink.Flush(); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	pw := &Session{
		encoder:     encoder,
		sink:        sink,
		queueReady:  make(chan struct{}, 1),
		keylogFlush: make(chan chan error),
		streamFlush: make(chan chan error),
		serveDone:   make(chan struct{}),
		ctx:         ctx,
		ctxCancel:   cancel,
		tcPackets:   []*TcPacket{},
		isClosed:    false,
		logger:      logger,
	}
	pw.maxBufferedBytes = maxBytes
	if maxBytes == 0 {
		pw.captureQueueBytes = defaultCaptureQueueBytes
	}
	go pw.serve(flushInterval, gracePeriod)
	return pw, nil
}

// WritePacketWithProcess preserves the historical process trailer used by
// ecapture.lua. The optional version/endpoint suffix disambiguates loopback
// ownership without changing the IP packet, TLS bytes, or pcapng block format.
func (pw *Session) WritePacketWithProcess(data []byte, timestamp time.Time, pid uint32, comm string, endpoint uint32, args []byte, truncated bool) error {
	if pid != 0 && endpoint >= 1 && endpoint <= 2 {
		comm, _, _ = strings.Cut(comm, "\x00")
		if len(comm) > 16 {
			comm = comm[:16]
		}
		trailer := make([]byte, 15+len(comm))
		binary.BigEndian.PutUint32(trailer, 0xCC0C4CFC)
		binary.BigEndian.PutUint32(trailer[4:], pid)
		trailer[8] = byte(len(comm))
		copy(trailer[9:], comm)
		trailer[9+len(comm)] = 1 // extension version
		trailer[10+len(comm)] = byte(endpoint)
		data = append(append([]byte(nil), data...), trailer...)
	} else {
		args = nil
	}
	if len(args) == 0 || len(args) > 256 || (truncated && len(args) != 256) || (!truncated && args[len(args)-1] != 0) {
		args = nil
	}
	if len(args) == 0 {
		truncated = false
	}
	return pw.queuePacket(data, timestamp, args, truncated)
}

// WritePacket queues a packet for the pcapng stream.
func (pw *Session) WritePacket(data []byte, timestamp time.Time) error {
	return pw.queuePacket(data, timestamp, nil, false)
}

func (pw *Session) queuePacket(data []byte, timestamp time.Time, args []byte, truncated bool) error {
	if err := pw.currentServeError(); err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "pcapng stream failed", err)
	}
	captureInfo := gopacket.CaptureInfo{
		Timestamp:      timestamp,
		CaptureLength:  len(data),
		Length:         len(data),
		InterfaceIndex: 0,
	}

	size := len(data) + len(args) + packetOverhead
	pw.queueMu.Lock()
	if pw.stopped {
		pw.queueMu.Unlock()
		return errors.New(errors.ErrCodeEventDispatch, "pcapng session is closed")
	}
	if !pw.reserveBufferedLocked(size) {
		pw.queueMu.Unlock()
		return ErrQueueFull
	}
	if pw.captureQueueBytes > 0 {
		if size > pw.captureQueueBytes-pw.queuedPacketBytes {
			// Drop the newest packet. An error would be logged by the
			// dispatcher for every packet, so report drops out of band.
			pw.droppedPackets++
			pw.dropsSinceLog++
			now := time.Now()
			var dropped, total uint64
			if pw.lastDropLog.IsZero() || now.Sub(pw.lastDropLog) >= dropLogInterval {
				dropped, total = pw.dropsSinceLog, pw.droppedPackets
				pw.dropsSinceLog = 0
				pw.lastDropLog = now
			}
			pw.queueMu.Unlock()
			if dropped != 0 && pw.logger != nil {
				pw.logger.Warn().Uint64("dropped", dropped).Uint64("total_dropped", total).
					Int("queue_bytes", pw.captureQueueBytes).
					Msg("pcapng packet queue full, the output cannot keep up; dropping new packets")
			}
			return nil
		}
		pw.queuedPacketBytes += size
	}
	pw.pendingPackets = append(pw.pendingPackets, &TcPacket{ci: captureInfo, data: append([]byte(nil), data...), args: append([]byte(nil), args...), argsTruncated: truncated})
	pw.queueMu.Unlock()

	// Subscriptions take packets on the timer. Only secrets need to wake them.
	if pw.maxBufferedBytes > 0 {
		return nil
	}

	// One notification is sufficient: the run loop drains the complete pending queue.
	select {
	case pw.queueReady <- struct{}{}:
	default:
	}
	return nil
}

// queueMu must be held. Charge per-record overhead so zero-length records are
// bounded as well as payload bytes. The reservation survives queue transfers.
func (pw *Session) reserveBufferedLocked(size int) bool {
	if pw.maxBufferedBytes == 0 {
		return true
	}
	if size > pw.maxBufferedBytes-pw.bufferedBytes {
		return false
	}
	pw.bufferedBytes += size
	return true
}

func (pw *Session) releaseBuffered(size int) {
	if pw.maxBufferedBytes == 0 {
		return
	}
	pw.queueMu.Lock()
	pw.bufferedBytes -= size
	pw.queueMu.Unlock()
}

// releasePacket returns an encoded packet's charge to both queue bounds.
func (pw *Session) releasePacket(packet *TcPacket) {
	if pw.maxBufferedBytes == 0 && pw.captureQueueBytes == 0 {
		return
	}
	size := len(packet.data) + len(packet.args) + packetOverhead
	pw.queueMu.Lock()
	if pw.maxBufferedBytes != 0 {
		pw.bufferedBytes -= size
	}
	if pw.captureQueueBytes != 0 {
		pw.queuedPacketBytes -= size
	}
	pw.queueMu.Unlock()
}

// DroppedPackets returns how many packets a full local capture queue dropped.
func (pw *Session) DroppedPackets() uint64 {
	pw.queueMu.Lock()
	defer pw.queueMu.Unlock()
	return pw.droppedPackets
}

func (pw *Session) takePendingData() ([]*TcPacket, [][]byte) {
	pw.queueMu.Lock()
	defer pw.queueMu.Unlock()

	packets := pw.pendingPackets
	keylogs := pw.pendingKeylogs
	pw.pendingPackets = nil
	pw.pendingKeylogs = nil
	return packets, keylogs
}

func (pw *Session) takePendingKeylogs() [][]byte {
	pw.queueMu.Lock()
	defer pw.queueMu.Unlock()

	keylogs := pw.pendingKeylogs
	pw.pendingKeylogs = nil
	return keylogs
}

func (pw *Session) writeQueuedKeylogs(keylogs [][]byte) error {
	if len(keylogs) == 0 {
		return nil
	}
	for _, keylogLine := range keylogs {
		if err := pw.encoder.WriteDecryptionSecretsBlock(pcapgo.DSB_SECRETS_TYPE_TLS, keylogLine); err != nil {
			return err
		}
		pw.releaseBuffered(len(keylogLine) + 32)
	}
	return pw.flushStream()
}

func (pw *Session) flushQueuedKeylogs() error {
	return pw.writeQueuedKeylogs(pw.takePendingKeylogs())
}

// savePacketBatch writes secrets that are already queued before writing the
// buffered packet batch. The timer and queue notification can become ready at
// the same time, so the timer cannot rely on the notification being selected
// first to preserve pcapng's sequential DSB-before-packet ordering.
func (pw *Session) savePacketBatch() (int, error) {
	if err := pw.writeQueuedKeylogs(pw.takePendingKeylogs()); err != nil {
		return 0, err
	}
	return pw.savePcapng()
}

// Keep the newest subscription packets for one more tick. A late packet
// from another CPU can then precede a FIN already in the previous batch.
func (pw *Session) flushSubscriptionBatch() (int, error) {
	packets, keylogs := pw.takePendingData()
	if err := pw.writeQueuedKeylogs(keylogs); err != nil {
		return 0, err
	}
	if len(pw.tcPackets) == 0 {
		pw.tcPackets = packets
		return 0, nil
	}

	// Merge late arrivals into the held batch before its single stable sort.
	// An idle tick releases the entire batch.
	cutoff := pw.tcPackets[0].ci.Timestamp
	for _, packet := range pw.tcPackets[1:] {
		if packet.ci.Timestamp.After(cutoff) {
			cutoff = packet.ci.Timestamp
		}
	}
	tail := packets[:0]
	for _, packet := range packets {
		if packet.ci.Timestamp.After(cutoff) {
			tail = append(tail, packet)
		} else {
			pw.tcPackets = append(pw.tcPackets, packet)
		}
	}
	clear(packets[len(tail):])
	n, err := pw.savePcapng()
	pw.tcPackets = tail
	return n, err
}

// run processes queued packets and keylogs and writes them to the pcapng encoder.
// All NgWriter operations are serialized in this single goroutine to avoid concurrent access.
func (pw *Session) run() {
	pw.serve(pcapFlushInterval, dsbGracePeriod)
}

func (pw *Session) serve(flushInterval, gracePeriod time.Duration) {
	defer close(pw.serveDone)

	ti := time.NewTicker(flushInterval)
	defer ti.Stop()

	// Hold each newly buffered packet batch for a short grace period so every DSB emitted
	// by the handshake is written first. Wireshark processes blocks sequentially;
	// the application traffic secrets must precede the encrypted packet blocks.
	var dsbGraceDeadline time.Time

	var i int
	for {
		select {
		case <-ti.C:
			if pw.maxBufferedBytes > 0 {
				n, err := pw.flushSubscriptionBatch()
				if err != nil {
					pw.recordServeError(err)
					return
				}
				pw.packetCount += n
				continue
			}
			if i == 0 || len(pw.tcPackets) == 0 {
				continue
			}
			// Always hold each packet batch for the full grace period. A
			// TLS 1.3 handshake emits multiple DSB entries, so seeing the first
			// one does not mean the traffic-secret set is complete.
			if time.Now().Before(dsbGraceDeadline) {
				continue
			}
			n, e := pw.savePacketBatch()
			if e != nil {
				pw.recordServeError(e)
				return
			} else {
				pw.packetCount += n
			}

			// reset counter, and reset tcPackets array
			i = 0
			pw.resetBatch()
			dsbGraceDeadline = time.Time{}
		case <-pw.queueReady:
			if pw.maxBufferedBytes > 0 {
				if err := pw.flushQueuedKeylogs(); err != nil {
					pw.recordServeError(err)
					return
				}
				continue
			}
			packets, keylogs := pw.takePendingData()
			if err := pw.writeQueuedKeylogs(keylogs); err != nil {
				pw.recordServeError(err)
				return
			}
			if len(packets) == 0 {
				continue
			}
			if dsbGraceDeadline.IsZero() {
				dsbGraceDeadline = time.Now().Add(gracePeriod)
			}
			pw.tcPackets = append(pw.tcPackets, packets...)
			i += len(packets)
		case result := <-pw.keylogFlush:
			err := pw.flushQueuedKeylogs()
			pw.recordServeError(err)
			result <- pw.currentServeError()
			if err != nil {
				return
			}
		case result := <-pw.streamFlush:
			packets, keylogs := pw.takePendingData()
			pw.tcPackets = append(pw.tcPackets, packets...)
			flushErr := pw.writeQueuedKeylogs(keylogs)
			if flushErr != nil {
				pw.recordServeError(flushErr)
				result <- pw.currentServeError()
				return
			}
			if len(pw.tcPackets) > 0 {
				n, err := pw.savePcapng()
				if err == nil {
					pw.packetCount += n
				}
				flushErr = stderrors.Join(flushErr, err)
				pw.resetBatch()
				i = 0
				dsbGraceDeadline = time.Time{}
			} else {
				flushErr = stderrors.Join(flushErr, pw.flushStream())
			}
			pw.recordServeError(flushErr)
			result <- pw.currentServeError()
			if flushErr != nil {
				return
			}
		case <-pw.ctx.Done():
			// Context canceled — drain all remaining queued data before exiting.
			pw.recordServeError(pw.drainOnShutdown())
			return
		}
	}
}

// drainOnShutdown drains remaining queued packets and keylogs and writes
// them to the PCAPNG file. Called only from the run loop on context cancellation.
// DSBs are written before packets to ensure Wireshark can decrypt the traffic.
func (pw *Session) drainOnShutdown() error {
	if err := pw.currentServeError(); err != nil {
		return err
	}
	packets, keylogs := pw.takePendingData()
	pw.tcPackets = append(pw.tcPackets, packets...)
	if err := pw.writeQueuedKeylogs(keylogs); err != nil {
		return err
	}
	if len(pw.tcPackets) > 0 {
		n, err := pw.savePcapng()
		pw.tcPackets = nil
		if err != nil {
			return err
		}
		pw.packetCount += n
	}
	return pw.flushStream()
}

// resetBatch empties the encoder batch for reuse. Truncating alone would keep
// every processed packet reachable through the backing array.
func (pw *Session) resetBatch() {
	clear(pw.tcPackets)
	pw.tcPackets = pw.tcPackets[:0]
}

// savePcapng writes all buffered packets and flushes the encoded stream.
func (pw *Session) savePcapng() (i int, err error) {
	// TC events can arrive from different per-CPU perf buffers out of timestamp
	// order. Preserve capture chronology so TCP/TLS reassembly does not see a
	// later segment before the data that precedes it.
	sort.SliceStable(pw.tcPackets, func(i, j int) bool {
		return pw.tcPackets[i].ci.Timestamp.Before(pw.tcPackets[j].ci.Timestamp)
	})
	for index, packet := range pw.tcPackets {
		err = pw.writePacket(packet)
		pw.releasePacket(packet)
		// The charge is gone, so the buffer must not outlive it: a sink that
		// blocks later in this batch would otherwise retain the whole batch
		// while the released capacity fills up with new packets.
		pw.tcPackets[index] = nil
		i++
		if err != nil {
			return
		}
	}

	if i == 0 {
		return
	}
	err = pw.flushStream()
	return
}

// writePacket writes a single packet through the pcapng encoder.
func (pw *Session) writePacket(pc *TcPacket) error {
	if len(pc.args) == 0 {
		return pw.encoder.WritePacket(pc.ci, pc.data)
	}
	// The retained gopacket fork does not expose EPB options. Flush its headers,
	// DSBs and packets before writing an EPB with standard comment options.
	if err := pw.encoder.Flush(); err != nil {
		return err
	}
	flag := 0
	if pc.argsTruncated {
		flag = 1
	}
	comment := fmt.Sprintf("eCapture argv v1 %d ", flag) + base64.StdEncoding.EncodeToString(pc.args)
	block := make([]byte, 28)
	block = append(block, pc.data...)
	block = append(block, make([]byte, (-len(pc.data))&3)...)
	block = binary.LittleEndian.AppendUint16(block, 1) // opt_comment
	block = binary.LittleEndian.AppendUint16(block, uint16(len(comment)))
	block = append(block, comment...)
	block = append(block, make([]byte, (-len(comment))&3)...)
	block = append(block, make([]byte, 8)...) // end-of-options and block length
	order := binary.LittleEndian              // NgWriter always emits little-endian, ns timestamps.
	order.PutUint32(block, 6)
	order.PutUint32(block[4:], uint32(len(block)))
	order.PutUint32(block[8:], uint32(pc.ci.InterfaceIndex))
	ts := uint64(pc.ci.Timestamp.UnixNano())
	order.PutUint32(block[12:], uint32(ts>>32))
	order.PutUint32(block[16:], uint32(ts))
	order.PutUint32(block[20:], uint32(pc.ci.CaptureLength))
	order.PutUint32(block[24:], uint32(pc.ci.Length))
	order.PutUint32(block[len(block)-4:], uint32(len(block)))
	n, err := pw.sink.Write(block)
	if err == nil && n != len(block) {
		err = io.ErrShortWrite
	}
	return err
}

// WriteKeyLog writes TLS master secret as a Decryption Secrets Block (DSB).
// The actual write is serialized through the run goroutine to avoid concurrent
// access to the underlying NgWriter (which is not thread-safe).
func (pw *Session) WriteKeyLog(keylogLine []byte) error {
	if err := pw.currentServeError(); err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "pcapng stream failed", err)
	}
	pw.queueMu.Lock()
	if pw.stopped {
		pw.queueMu.Unlock()
		return errors.New(errors.ErrCodeEventDispatch, "pcapng session is closed")
	}
	if !pw.reserveBufferedLocked(len(keylogLine) + 32) {
		pw.queueMu.Unlock()
		return ErrQueueFull
	}
	// Copy only after reserving bounded queue capacity.
	pw.pendingKeylogs = append(pw.pendingKeylogs, append([]byte(nil), keylogLine...))
	pw.queueMu.Unlock()

	select {
	case pw.queueReady <- struct{}{}:
	default:
	}
	return nil
}

// FlushKeylogs synchronously writes every DSB queued before the call. The
// borrowed KeylogAdapter uses this without taking ownership of the session.
func (pw *Session) FlushKeylogs() error {
	pw.queueMu.Lock()
	stopped := pw.stopped
	serveDone := pw.serveDone
	pw.queueMu.Unlock()
	if stopped {
		<-serveDone
		return pw.currentServeError()
	}
	result := make(chan error, 1)
	select {
	case pw.keylogFlush <- result:
	case <-serveDone:
		return pw.currentServeError()
	}
	select {
	case err := <-result:
		return err
	case <-serveDone:
		return pw.currentServeError()
	}
}

// Flush synchronously drains data accepted before the call and flushes the
// pcapng encoder and underlying sink. NgWriter access remains serialized by
// the run goroutine.
func (pw *Session) Flush() error {
	select {
	case <-pw.serveDone:
		return pw.currentServeError()
	default:
	}
	result := make(chan error, 1)
	select {
	case pw.streamFlush <- result:
	case <-pw.serveDone:
		return pw.currentServeError()
	}
	select {
	case err := <-result:
		return err
	case <-pw.serveDone:
		return pw.currentServeError()
	}
}

// Close stops the pcapng session and flushes any buffered data.
// This should be called when the program exits to ensure all data is written.
func (pw *Session) Close() error {
	pw.closeMu.Lock()
	defer pw.closeMu.Unlock()

	if pw.isClosed {
		return pw.closeErr
	}
	defer func() {
		pw.isClosed = true
	}()

	// Stop accepting packets before the final queue drain. This prevents a
	// producer from appending after the run loop has exited.
	pw.queueMu.Lock()
	pw.stopped = true
	pw.queueMu.Unlock()

	// Stop the run goroutine by canceling its context.
	// The run goroutine will flush remaining packets before exiting.
	pw.ctxCancel()

	// Wait for the run goroutine to finish all pending writes.
	// This ensures no concurrent access to the NgWriter after this point.
	<-pw.serveDone
	// Dropped packets make the capture partial even when every accepted
	// packet was written, so the owner must not see a successful close. This
	// single summary replaces a dispatcher error for every dropped packet. It
	// is also logged here because an owner that reports a pipeline failure
	// does not render the errors joined to it.
	var incomplete error
	if dropped := pw.DroppedPackets(); dropped != 0 {
		if pw.logger != nil {
			pw.logger.Warn().Uint64("total_dropped", dropped).Int("queue_bytes", pw.captureQueueBytes).
				Msg("pcapng capture is incomplete: packets were dropped because the output could not keep up")
		}
		incomplete = errors.Wrap(errors.ErrCodeEventDispatch,
			fmt.Sprintf("dropped %d packets because the output could not keep up with the %d-byte packet queue", dropped, pw.captureQueueBytes),
			ErrIncompleteCapture)
	}

	// Final flush to ensure all data reaches the underlying sink.
	var closeErrors []error
	if err := pw.currentServeError(); err != nil {
		pw.closeErr = err
		if incomplete != nil {
			pw.closeErr = stderrors.Join(err, incomplete)
		}
		return pw.closeErr
	}
	closeErrors = append(closeErrors, pw.flushStream(), incomplete)
	if pw.packetCount == 0 {
		closeErrors = append(closeErrors, errors.Wrap(errors.ErrCodeEventNotReady, "nothing captured, please check your network interface, see \"ecapture tls -h\" for more information.", nil))
	}
	pw.closeErr = stderrors.Join(closeErrors...)
	return pw.closeErr
}

func (pw *Session) flushStream() error {
	if err := pw.currentServeError(); err != nil {
		return err
	}
	if err := pw.encoder.Flush(); err != nil {
		return err
	}
	return pw.sink.Flush()
}

func (pw *Session) recordServeError(err error) {
	if err == nil {
		return
	}
	if reporter, ok := pw.sink.(interface {
		Fail(error)
		Err() error
	}); ok {
		reporter.Fail(err)
		err = reporter.Err()
	}
	pw.serveErrMu.Lock()
	if pw.serveErr == nil {
		pw.serveErr = err
	}
	pw.serveErrMu.Unlock()
	pw.queueMu.Lock()
	pw.stopped = true
	pw.pendingPackets = nil
	pw.pendingKeylogs = nil
	pw.bufferedBytes = 0
	pw.queuedPacketBytes = 0
	pw.queueMu.Unlock()
	pw.tcPackets = nil
}

func (pw *Session) currentServeError() error {
	if source, ok := pw.sink.(interface{ Err() error }); ok {
		if err := source.Err(); err != nil {
			return err
		}
	}
	pw.serveErrMu.Lock()
	defer pw.serveErrMu.Unlock()
	return pw.serveErr
}

// nullTerminatedString returns the string up to the first null byte
func nullTerminatedString(data []byte) string {
	for i, b := range data {
		if b == 0 {
			return string(data[:i])
		}
	}
	return string(data)
}

// IsEmptyCapture reports whether err is only the "nothing captured" notice
// that Close returns for a session that encoded no packet. That notice is not
// an output failure: a caller may log it and treat the capture as finished.
// A capture that dropped packets (ErrIncompleteCapture) is never reported as
// empty.
func IsEmptyCapture(err error) bool {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range joined.Unwrap() {
			if !IsEmptyCapture(child) {
				return false
			}
		}
		return true
	}
	value, ok := err.(*errors.Error)
	return ok && value.Code == errors.ErrCodeEventNotReady && value.Cause == nil
}
