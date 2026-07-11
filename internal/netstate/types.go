// Package netstate reports default-route/interface/counter state. This file
// holds only the Snapshot type (SPEC.md §5); the Collector, PromCollector,
// and polling logic are implemented separately.
package netstate

import (
	"net/netip"
	"time"
)

// Snapshot is a point-in-time view of the host's default route and the
// interface it currently uses.
type Snapshot struct {
	Time      time.Time
	HasRoute  bool
	Gateway   netip.Addr
	Interface string
	CarrierUp bool

	RxBytes, TxBytes     uint64
	RxErrors, TxErrors   uint64
	RxDropped, TxDropped uint64
}
