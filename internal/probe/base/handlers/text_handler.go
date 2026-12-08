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

package handlers

import (
	stderrors "errors"
	"sync"

	"github.com/gojue/ecapture/v2/internal/domain"
	"github.com/gojue/ecapture/v2/internal/errors"
	"github.com/gojue/ecapture/v2/internal/output/writers"
)

// maxRetainedTextBuf bounds the reusable render buffer kept between events.
const maxRetainedTextBuf = 1 << 20

// TextHandler handles events by writing their encoded output to a destination.
// It delegates formatting to the event itself via String() or StringHex() methods.
type TextHandler struct {
	writer   writers.OutputWriter
	useHex   bool
	mu       sync.Mutex
	buf      []byte
	closed   bool
	closeErr error
}

// Supports accepts user-visible output events but excludes TLS secrets and raw
// packets, which have dedicated representations.
func (h *TextHandler) Supports(event domain.Event) bool {
	return event != nil && event.Type() == domain.EventTypeOutput &&
		!isSecretEvent(event) && !isPacketEvent(event)
}

func (h *TextHandler) Writer() writers.OutputWriter {
	return h.writer
}

// NewTextHandler creates a new TextHandler with the provided writer.
// Events format themselves via String() or StringHex() methods.
func NewTextHandler(writer writers.OutputWriter, useHex bool) *TextHandler {
	if writer == nil {
		writer = writers.NewStdoutWriter()
	}
	return &TextHandler{
		writer: writer,
		useHex: useHex,
	}
}

// render formats the event once, preferring StringHex() in hex mode.
func render(event domain.Event, useHex bool) string {
	if useHex {
		type hexStringer interface {
			StringHex() string
		}
		if hs, ok := event.(hexStringer); ok {
			return hs.StringHex()
		}
	}
	return event.String()
}

// Handle processes an event and writes its formatted output.
// The event is responsible for its own formatting via String() or StringHex() methods.
func (h *TextHandler) Handle(event domain.Event) error {
	if event == nil {
		return errors.New(errors.ErrCodeEventValidation, "event cannot be nil")
	}
	if !h.Supports(event) {
		return errors.New(errors.ErrCodeEventDispatch, "text handler does not support event")
	}

	// Format outside the lock so concurrent readers still render in parallel.
	output := render(event, h.useHex)

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return errors.New(errors.ErrCodeEventDispatch, "text handler is closed")
	}

	// Skip empty output (event not ready or filtered out)
	if output == "" {
		return nil
	}

	// Build the line once in a reused buffer. Every sink behind this handler
	// writes synchronously or copies (bufio, WebSocket) before Write returns,
	// so the buffer is not retained.
	h.buf = append(h.buf[:0], output...)
	if h.buf[len(h.buf)-1] != '\n' {
		h.buf = append(h.buf, '\n')
	}

	_, err := h.writer.Write(h.buf)
	if cap(h.buf) > maxRetainedTextBuf {
		h.buf = nil // do not pin a rare oversized event's buffer
	}
	if err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "failed to write event output", err)
	}
	if err := h.writer.Flush(); err != nil {
		return errors.Wrap(errors.ErrCodeEventDispatch, "failed to flush event output", err)
	}
	return nil
}

// Close closes the handler and releases resources.
func (h *TextHandler) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	if h.writer == nil {
		return nil
	}
	h.closeErr = stderrors.Join(h.writer.Flush(), h.writer.Close())
	return h.closeErr
}

// Name returns the handler's identifier.
func (h *TextHandler) Name() string {
	return ModeText
}
