package nodejs

import (
	"context"

	"github.com/quay/claircore/indexer"
	"github.com/quay/claircore/internal/language"
)

// Deprecated: Use the Coalescer from [NewEcosystem].
func NewCoalescer(ctx context.Context) (indexer.Coalescer, error) {
	return language.NewCoalescer(ctx)
}
