package java

import (
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

var (
	tracer trace.Tracer
	meter  metric.Meter

	searchCounter metric.Int64Counter
)

func init() {
	const name = "github.com/quay/claircore/java"
	tracer = otel.Tracer(name)
	meter = otel.Meter(name)

	var err error
	searchCounter, err = meter.Int64Counter("search.total",
		metric.WithDescription("Number of maven search queries issued"),
		metric.WithUnit("{count}"))
	if err != nil {
		panic(err)
	}
}
