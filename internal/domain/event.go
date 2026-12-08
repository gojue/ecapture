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

package domain

import "github.com/gojue/ecapture/v2/internal/output/writers"

// EventType defines the category of an event.
type EventType uint8

const (
	// EventTypeOutput indicates events that should be written to output.
	EventTypeOutput EventType = iota

	// EventTypeModuleData indicates events stored as module cache data.
	EventTypeModuleData

	// EventTypeProcessor indicates events processed by the event processor.
	EventTypeProcessor
)

// Event defines the interface for all events captured by probes.
type Event interface {
	// DecodeFromBytes deserializes the event from raw bytes.
	DecodeFromBytes(data []byte) error

	// String returns a human-readable representation of the event.
	String() string

	// StringHex returns a hexadecimal representation of the event.
	StringHex() string

	// Clone creates a deep copy of the event.
	Clone() Event

	// Type returns the category of this event.
	Type() EventType

	// UUID returns a unique identifier for this event.
	UUID() string

	// Validate checks if the event data is valid.
	Validate() error
}

// EventHandler processes events after they are decoded.
type EventHandler interface {
	// Supports reports whether this handler accepts event. Dispatchers must call
	// it before Handle so representation handlers cannot consume each other's
	// semantic event classes.
	Supports(event Event) bool

	// Handle processes a decoded event.
	Handle(event Event) error

	// Name returns the handler's identifier.
	Name() string

	// Writer returns the associated byte sink. Typed publisher handlers return
	// nil because they do not own a ByteSink.
	Writer() writers.OutputWriter
}

// TruncatablePayload is implemented by events that carry captured payload data
// and can clamp it to a maximum length. BaseProbe applies the --tsize limit
// through this interface before dispatch, so every consumer sees the same
// truncated payload. A max of zero leaves the payload untouched.
type TruncatablePayload interface {
	TruncatePayload(max uint64)
}

// EventDispatcher manages event distribution to registered handlers.
type EventDispatcher interface {
	// Register adds an event handler to the dispatcher.
	Register(handler EventHandler) error

	// Unregister removes an event handler from the dispatcher.
	Unregister(handlerName string) error

	// Dispatch sends an event to all registered handlers.
	Dispatch(event Event) error

	// Close stops the dispatcher and releases resources.
	Close() error
}
