package netstate

import "github.com/prometheus/client_golang/prometheus"

// Descriptors for promCollector. Label sets are dynamic (a single
// "interface"/"gateway" value at a time, per SPEC §5), so this is an
// "unchecked" collector: Describe sends the Desc values but Collect is free
// to send zero or one metric per Desc depending on current state.
var (
	linkUpDesc = prometheus.NewDesc(
		"stakeout_link_up",
		"1 if the current default-route interface reports carrier up, else 0.",
		[]string{"interface"}, nil,
	)
	defaultRoutePresentDesc = prometheus.NewDesc(
		"stakeout_default_route_present",
		"1 if a default route currently exists, else 0.",
		nil, nil,
	)
	defaultRouteInfoDesc = prometheus.NewDesc(
		"stakeout_default_route_info",
		"Always 1; present only while a default route exists.",
		[]string{"interface", "gateway"}, nil,
	)
	rxBytesDesc = prometheus.NewDesc(
		"stakeout_interface_receive_bytes_total",
		"Interface receive bytes, from the kernel counter.",
		[]string{"interface"}, nil,
	)
	txBytesDesc = prometheus.NewDesc(
		"stakeout_interface_transmit_bytes_total",
		"Interface transmit bytes, from the kernel counter.",
		[]string{"interface"}, nil,
	)
	rxErrorsDesc = prometheus.NewDesc(
		"stakeout_interface_receive_errors_total",
		"Interface receive errors, from the kernel counter.",
		[]string{"interface"}, nil,
	)
	txErrorsDesc = prometheus.NewDesc(
		"stakeout_interface_transmit_errors_total",
		"Interface transmit errors, from the kernel counter.",
		[]string{"interface"}, nil,
	)
	rxDroppedDesc = prometheus.NewDesc(
		"stakeout_interface_receive_dropped_total",
		"Interface receive drops, from the kernel counter.",
		[]string{"interface"}, nil,
	)
	txDroppedDesc = prometheus.NewDesc(
		"stakeout_interface_transmit_dropped_total",
		"Interface transmit drops, from the kernel counter.",
		[]string{"interface"}, nil,
	)
)

// promCollector implements prometheus.Collector over a live Collector.
type promCollector struct {
	c *Collector
}

// NewPromCollector returns a prometheus.Collector that reports the live
// Collector's snapshot on every scrape (SPEC §5). Only the current
// default-route interface is ever labelled; if the route disappears, the
// last-known interface's counters keep being reported while
// stakeout_default_route_present drops to 0 and stakeout_default_route_info
// is omitted.
func NewPromCollector(c *Collector) prometheus.Collector {
	return &promCollector{c: c}
}

func (p *promCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- linkUpDesc
	ch <- defaultRoutePresentDesc
	ch <- defaultRouteInfoDesc
	ch <- rxBytesDesc
	ch <- txBytesDesc
	ch <- rxErrorsDesc
	ch <- txErrorsDesc
	ch <- rxDroppedDesc
	ch <- txDroppedDesc
}

func (p *promCollector) Collect(ch chan<- prometheus.Metric) {
	snap := p.c.Snapshot()

	present := 0.0
	if snap.HasRoute {
		present = 1
	}
	ch <- prometheus.MustNewConstMetric(defaultRoutePresentDesc, prometheus.GaugeValue, present)

	if snap.HasRoute {
		ch <- prometheus.MustNewConstMetric(defaultRouteInfoDesc, prometheus.GaugeValue, 1, snap.Interface, snap.Gateway.String())
	}

	if snap.Interface == "" {
		return
	}

	linkUp := 0.0
	if snap.CarrierUp {
		linkUp = 1
	}
	ch <- prometheus.MustNewConstMetric(linkUpDesc, prometheus.GaugeValue, linkUp, snap.Interface)

	ch <- prometheus.MustNewConstMetric(rxBytesDesc, prometheus.CounterValue, float64(snap.RxBytes), snap.Interface)
	ch <- prometheus.MustNewConstMetric(txBytesDesc, prometheus.CounterValue, float64(snap.TxBytes), snap.Interface)
	ch <- prometheus.MustNewConstMetric(rxErrorsDesc, prometheus.CounterValue, float64(snap.RxErrors), snap.Interface)
	ch <- prometheus.MustNewConstMetric(txErrorsDesc, prometheus.CounterValue, float64(snap.TxErrors), snap.Interface)
	ch <- prometheus.MustNewConstMetric(rxDroppedDesc, prometheus.CounterValue, float64(snap.RxDropped), snap.Interface)
	ch <- prometheus.MustNewConstMetric(txDroppedDesc, prometheus.CounterValue, float64(snap.TxDropped), snap.Interface)
}
