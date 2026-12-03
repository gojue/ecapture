// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

// Package dstfilter holds the --dst / --dst-host destination filter shared by the
// probes that enforce it in-kernel: static "ip:port" keys plus "name:port" hosts
// resolved at start and re-resolved periodically into an eBPF hash map. The probe
// owns the map (it looks it up by name and gates on whether filtering is enabled and
// supported); this package only parses, resolves and Puts.
package dstfilter

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/rs/zerolog"

	"github.com/gojue/ecapture/v2/internal/errors"
)

// Key mirrors the kernel's dst filter map key: struct gotls_dst_key in
// kern/gotls_kern.c and struct tcp_dst_key in kern/tcp_kern.c, both
// { u8 ip[16]; u16 port; u16 pad; } (20 bytes; IPv4 in ip[0..3], rest zero; port
// in host byte order). Any probe whose map uses this package must keep that layout.
type Key struct {
	IP   [16]byte
	Port uint16
	Pad  uint16
}

// ResolveTimeout bounds a single DNS resolution for --dst-host.
const ResolveTimeout = 5 * time.Second

// Filter loads --dst/--dst-host destinations into a probe's eBPF filter map and
// runs the periodic --dst-host re-resolve.
type Filter struct {
	logger zerolog.Logger

	// cancel/wg stop the --dst-host periodic re-resolve goroutine (started by the
	// probe's Start, after its manager Start succeeds) on Stop. cancel cancels the
	// context each resolve's lookup is bounded by, so a lookup in flight at Stop time
	// is interrupted rather than left to run to its own timeout. once makes stopping
	// safe to call even if the goroutine was never started, or if Stop races the
	// ticker.
	cancel context.CancelFunc
	once   sync.Once
	wg     sync.WaitGroup
}

// New returns a Filter that logs to logger.
func New(logger zerolog.Logger) *Filter {
	return &Filter{logger: logger}
}

// Populate loads the --dst and --dst-host destinations into the eBPF filter map m:
// it Puts the static --dst keys, then resolves each --dst-host name once and Puts
// its IPv4 results too. The caller (a probe's Start, between InitWithOptions and
// bpfManager.Start) is responsible for calling this before probes attach, since
// dst_filter_enabled is a compile-time constant already baked into the program by
// then -- populating the map afterwards would drop traffic arriving in the gap.
// The caller also does the map lookup and only calls this when filtering is
// configured and supported. It returns the parsed --dst-host host:port map and the
// set of keys already added, for StartResolveLoop; hostPorts is nil if there is
// nothing to periodically re-resolve (no --dst-host).
func (f *Filter) Populate(ctx context.Context, m *ebpf.Map, dsts, hosts []string) (hostPorts map[string]uint16, known map[Key]bool, err error) {
	known = make(map[Key]bool, len(dsts)+len(hosts))
	for _, d := range dsts {
		key, err := ParseDst(d)
		if err != nil {
			return nil, nil, err
		}
		if err := m.Put(key, uint8(1)); err != nil {
			return nil, nil, errors.NewEBPFLoadError(mapName(m)+" put "+d, err)
		}
		known[key] = true
		f.logger.Info().Str("dst", d).Msg("dst filter added")
	}

	if len(hosts) == 0 {
		return nil, known, nil
	}

	hostPorts = make(map[string]uint16, len(hosts))
	for _, d := range hosts {
		host, port, err := ParseHost(d)
		if err != nil {
			return nil, nil, err
		}
		hostPorts[host] = port
	}

	// One-time resolve, bounded by the caller's ctx (the probe's own lifetime
	// context); this runs synchronously inside Start, so there is no separate
	// cancellation concern here the way there is for the periodic goroutine (see
	// StartResolveLoop).
	hostResolveIter(ctx, hostPorts, func(ctx context.Context, host string, port uint16) {
		f.resolveAndAddDstHost(ctx, m, host, port, known)
	})

	return hostPorts, known, nil
}

// mapName returns m's kernel name for error messages, or "dst filter" if it cannot
// be read (Info fails, or the kernel reports no name).
func mapName(m *ebpf.Map) string {
	if info, err := m.Info(); err == nil && info.Name != "" {
		return info.Name
	}
	return "dst filter"
}

// lookupFunc matches net.Resolver.LookupIPAddr's signature; tests inject a fake one
// so dst-host resolution can be exercised without real DNS.
type lookupFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// hostResolveIter calls resolve once per entry in hostPorts, checking ctx before each
// one (not just once at the top, and not only between periodic ticks): if resolve
// itself is ctx-aware (as resolveAndAddDstHost/resolveDstHost are, via
// net.Resolver.LookupIPAddr), a cancelled ctx both interrupts a lookup already in
// flight and stops the iteration from starting another one, so the caller returns
// promptly instead of potentially waiting out len(hostPorts) lookups.
func hostResolveIter(ctx context.Context, hostPorts map[string]uint16, resolve func(ctx context.Context, host string, port uint16)) {
	for host, port := range hostPorts {
		if ctx.Err() != nil {
			return
		}
		resolve(ctx, host, port)
	}
}

// resolveAndAddDstHost resolves host once (bounded by ctx) and Puts any IPv4 result
// not already in known into m, logging "dst filter added" for each one added and
// marking it known. A resolve failure or a failed Put is logged as a warning; the
// caller keeps going either way, since a transient DNS or map error should not abort
// the probe.
func (f *Filter) resolveAndAddDstHost(ctx context.Context, m *ebpf.Map, host string, port uint16, known map[Key]bool) {
	ips := f.resolveDstHost(ctx, net.DefaultResolver.LookupIPAddr, host)
	for _, key := range newKeys(known, ips, port) {
		if err := m.Put(key, uint8(1)); err != nil {
			f.logger.Warn().Err(err).Str("host", host).Str("ip", keyIP(key).String()).
				Msg("dst filter put failed")
			continue
		}
		known[key] = true
		f.logger.Info().Str("host", host).Str("ip", keyIP(key).String()).Msg("dst filter added")
	}
}

// resolveDstHost resolves host via lookup, bounded by a child of ctx with
// ResolveTimeout, and returns its IPv4 addresses, logging a debug message and
// skipping any IPv6 result (the eBPF key format mirrors 0001's IPv4-only --dst, so
// IPv6 destinations are not matched in-kernel). A resolve failure is logged as a
// warning and yields no addresses; that includes ctx being cancelled mid-lookup,
// which is intentional (see StartResolveLoop).
func (f *Filter) resolveDstHost(ctx context.Context, lookup lookupFunc, host string) []net.IP {
	lookupCtx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	addrs, err := lookup(lookupCtx, host)
	if err != nil {
		f.logger.Warn().Err(err).Str("host", host).Msg("dst-host resolve failed")
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP.To4() == nil {
			f.logger.Debug().Str("host", host).Str("ip", a.IP.String()).
				Msg("dst-host resolved an IPv6 address, skipping (IPv4 only)")
			continue
		}
		ips = append(ips, a.IP)
	}
	return ips
}

// StartResolveLoop runs the periodic re-resolve for hostPorts every interval until
// Stop is called (from the probe's Close). The probe only calls it once
// bpfManager.Start has succeeded. known is owned by this goroutine alone from here
// on (Populate no longer touches it), so it needs no locking.
//
// The loop's own ctx (not the probe's Context(), which is only cancelled late in
// BaseProbe.Close, after readers have already been torn down) is the parent of every
// lookup's timeout context, and hostResolveIter checks it between hosts. That means
// cancelling it from Stop both interrupts any lookup in flight and stops the loop
// from starting another one, so Close returns promptly instead of potentially
// blocking for up to len(hostPorts) * ResolveTimeout.
func (f *Filter) StartResolveLoop(m *ebpf.Map, hostPorts map[string]uint16, known map[Key]bool, interval time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	f.cancel = cancel
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				hostResolveIter(ctx, hostPorts, func(ctx context.Context, host string, port uint16) {
					f.resolveAndAddDstHost(ctx, m, host, port, known)
				})
			case <-ctx.Done():
				return
			}
		}
	}()
}

// Stop stops the dst-host re-resolve goroutine, if one was started, and waits for
// it to exit. It is idempotent and safe to call even if the goroutine was never
// started (e.g. no --dst-host, or a zero resolve interval), and returns promptly
// even if the goroutine is mid-lookup when called, since cancelling its ctx
// interrupts that lookup (see StartResolveLoop).
func (f *Filter) Stop() {
	f.once.Do(func() {
		if f.cancel != nil {
			f.cancel()
		}
		f.wg.Wait()
	})
}

// keyIP returns the IPv4 address encoded in a Key.
func keyIP(k Key) net.IP {
	return net.IP(append([]byte(nil), k.IP[:4]...))
}

// ParseDst parses a --dst value ("ip:port") into a Key.
func ParseDst(d string) (Key, error) {
	var key Key
	host, portStr, err := net.SplitHostPort(d)
	if err != nil {
		return key, fmt.Errorf("invalid --dst %q (want ip:port): %w", d, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return key, fmt.Errorf("invalid --dst port %q: %w", d, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return key, fmt.Errorf("invalid --dst ip %q (an IP address, not a hostname)", d)
	}
	if v4 := ip.To4(); v4 != nil {
		copy(key.IP[:4], v4)
	} else {
		copy(key.IP[:], ip.To16())
	}
	key.Port = uint16(port)
	return key, nil
}

// ParseHost parses a --dst-host value ("name:port"). The port is required and
// must be numeric. host must not be an IP address (IPs are --dst's job); this keeps
// the two flags from overlapping and catches a likely copy-paste mistake early.
func ParseHost(s string) (host string, port uint16, err error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("invalid --dst-host %q (want name:port): %w", s, err)
	}
	if net.ParseIP(host) != nil {
		return "", 0, fmt.Errorf("invalid --dst-host %q: %q is an IP address, use --dst instead", s, host)
	}
	p64, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid --dst-host port %q: %w", s, err)
	}
	return host, uint16(p64), nil
}

// newKeys returns the Key for each IPv4 address in ips at port that is not
// already in known. It does not mutate known or ips; the caller marks a key known
// once it is actually Put into the eBPF map, so a failed Put is retried next
// resolve instead of being forgotten.
func newKeys(known map[Key]bool, ips []net.IP, port uint16) []Key {
	var out []Key
	for _, ip := range ips {
		v4 := ip.To4()
		if v4 == nil {
			continue
		}
		var key Key
		copy(key.IP[:4], v4)
		key.Port = port
		if known[key] {
			continue
		}
		out = append(out, key)
	}
	return out
}
