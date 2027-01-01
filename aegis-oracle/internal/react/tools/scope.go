package tools

import "context"

type assetScopeKey struct{}

// WithAssetScope limits the asset-aware tools to the given asset IDs.
//
// Oracle stores every tenant's assets and findings together, so the ASM passes
// the assets the asking user may see. A nil slice means no limit (platform
// administrators and direct callers); an empty one means no assets at all.
func WithAssetScope(ctx context.Context, allowed []string) context.Context {
	if allowed == nil {
		return ctx
	}
	set := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		set[id] = struct{}{}
	}
	return context.WithValue(ctx, assetScopeKey{}, set)
}

func assetAllowed(ctx context.Context, assetID string) bool {
	set, limited := ctx.Value(assetScopeKey{}).(map[string]struct{})
	if !limited {
		return true
	}
	_, ok := set[assetID]
	return ok
}
