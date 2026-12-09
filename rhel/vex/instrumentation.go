package vex

import (
	"context"
	"log/slog"

	"github.com/nalgeon/unsure/ull"
	"github.com/package-url/packageurl-go"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
)

var (
	tracer trace.Tracer
	meter  metric.Meter

	badPurlCount       metric.Int64Gauge
	badPurlUniq        metric.Int64Gauge
	badPurlDocuments   metric.Int64Gauge
	processedDocuments metric.Int64Gauge
)

func init() {
	const name = "github.com/quay/claircore/rhel/vex"
	tracer = otel.Tracer(name)
	meter = otel.Meter(name)

	var err error
	badPurlCount, err = meter.Int64Gauge("claircore.rhel.vex.bad_purl.errors",
		metric.WithDescription("Number of unique PURLs causing a \"bad PURL\" error"),
		metric.WithUnit("{count}"))
	if err != nil {
		panic(err)
	}
	badPurlUniq, err = meter.Int64Gauge("claircore.rhel.vex.bad_purl.unique",
		metric.WithDescription("Observed number of unique bad PURLs"),
		metric.WithUnit("{count}"))
	if err != nil {
		panic(err)
	}
	badPurlDocuments, err = meter.Int64Gauge("claircore.rhel.vex.bad_purl.documents",
		metric.WithDescription("Observed number of documents with bad PURLs"),
		metric.WithUnit("{count}"))
	if err != nil {
		panic(err)
	}
	processedDocuments, err = meter.Int64Gauge("claircore.rhel.vex.documents.processed",
		metric.WithDescription("Observed number of documents"),
		metric.WithUnit("{count}"))
	if err != nil {
		panic(err)
	}
}

var (
	vexPurlErrorKey            = attribute.Key("vex.purl.error")
	vexPurlErrorPackageName    = attribute.NewSet(vexPurlErrorKey.String("PackageName"))
	vexPurlErrorModuleName     = attribute.NewSet(vexPurlErrorKey.String("ModuleName"))
	vexPurlErrorFixedInVersion = attribute.NewSet(vexPurlErrorKey.String("FixedInVersion"))
)

// ParseMetrics holds metrics for a [Parser].
type parseMetrics struct {
	// BadPurl records metrics around bad PURLs.
	//
	// This uses [UltraLogLog] sketches, which allow for accurate cardinality
	// estimates with the ability to merge the sketches. This is exploited to
	// allow for tracking the number of unique PURLs indirectly.
	//
	// [UltraLogLog]: https://arxiv.org/abs/2308.16862
	badPurl struct {
		PackageName    *ull.Sketch
		ModuleName     *ull.Sketch
		FixedInVersion *ull.Sketch
		Documents      *ull.Sketch
	}
	// Documents records metrics for processing VEX documents.
	documents struct {
		Count int64
	}
}

// Init does any needed setup.
func (m *parseMetrics) Init() {
	m.badPurl.PackageName = ull.New()
	m.badPurl.ModuleName = ull.New()
	m.badPurl.FixedInVersion = ull.New()
	m.badPurl.Documents = ull.New()
}

// Submit does finalization work and then submits the collected metrics.
func (m *parseMetrics) Submit(ctx context.Context) {
	if badPurlUniq.Enabled(ctx) {
		uniq := ull.New()
		uniq.Merge(m.badPurl.ModuleName)
		uniq.Merge(m.badPurl.PackageName)
		uniq.Merge(m.badPurl.FixedInVersion)
		badPurlUniq.Record(ctx, int64(uniq.Count()))
	}
	if badPurlCount.Enabled(ctx) {
		moduleName := int64(m.badPurl.ModuleName.Count())
		badPurlCount.Record(ctx, moduleName, metric.WithAttributeSet(vexPurlErrorModuleName))
		packageName := int64(m.badPurl.PackageName.Count())
		badPurlCount.Record(ctx, packageName, metric.WithAttributeSet(vexPurlErrorPackageName))
		fixedInVersion := int64(m.badPurl.FixedInVersion.Count())
		badPurlCount.Record(ctx, fixedInVersion, metric.WithAttributeSet(vexPurlErrorFixedInVersion))
	}
	if badPurlDocuments.Enabled(ctx) {
		docs := int64(m.badPurl.Documents.Count())
		badPurlDocuments.Record(ctx, docs)
	}
	// Don't bother with an enabled check: there's no extra processing to do.
	processedDocuments.Record(ctx, m.documents.Count)
}

// BadPurlPackageName records a VEX document containing a PURL deemed incorrect
// for package name reasons.
func (m *parseMetrics) BadPurlPackageName(ctx context.Context, doc string, purl *packageurl.PackageURL, err error) {
	m.recordBadPurl(ctx, doc, purl, err, m.badPurl.PackageName)
}

// BadPurlModuleName records a VEX document containing a PURL deemed incorrect
// for module name reasons.
func (m *parseMetrics) BadPurlModuleName(ctx context.Context, doc string, purl *packageurl.PackageURL, err error) {
	m.recordBadPurl(ctx, doc, purl, err, m.badPurl.ModuleName)
}

// BadPurlFixedInVersion records a VEX document containing a PURL deemed incorrect
// for version reasons.
func (m *parseMetrics) BadPurlFixedInVersion(ctx context.Context, doc string, purl *packageurl.PackageURL, err error) {
	m.recordBadPurl(ctx, doc, purl, err, m.badPurl.FixedInVersion)
}

// RecordBadPurl emits a log line and updates the sketches if needed.
func (m *parseMetrics) recordBadPurl(ctx context.Context, doc string, purl *packageurl.PackageURL, err error, which *ull.Sketch) {
	var missing string
	switch which {
	case m.badPurl.PackageName:
		missing = "PackageName"
	case m.badPurl.ModuleName:
		missing = "ModuleName"
	case m.badPurl.FixedInVersion:
		missing = "FixedInVersion"
	default:
		panic("unreachable")
	}
	slog.WarnContext(ctx, "bad purl", "link", doc, "missing", missing, "reason", err, "purl", purl)
	if badPurlCount.Enabled(ctx) || badPurlUniq.Enabled(ctx) {
		p := []byte(purl.ToString())
		which.Add(p)
	}
	if badPurlDocuments.Enabled(ctx) {
		m.badPurl.Documents.Add([]byte(doc))
	}
}

// ProcessedDocument increments the running count of processed documents.
func (m *parseMetrics) ProcessedDocument(ctx context.Context) {
	// Don't bother with an enabled check: an add is cheap.
	m.documents.Count++
}
