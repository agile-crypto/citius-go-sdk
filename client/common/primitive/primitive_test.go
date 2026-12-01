package primitive

import (
	"testing"

	"github.com/agile-crypto/citius-go-sdk/client/common/scope"
	"github.com/stretchr/testify/require"
)

func TestPrimitive_String_AllHaveStringRepr(t *testing.T) {
	for p := Unknown + 1; p < maxPrimitive; p++ {
		str := p.String()
		if str == "unknown" {
			t.Errorf("Primitive %d does not have a string representation", p)
		}
	}
}

func TestGetPrimitive_AllScopesMapToSomePrimitive(t *testing.T) {
	for _, s := range scope.ListScopes() {
		p := GetPrimitive(s)
		if p == Unknown {
			t.Errorf("Scope %v does not map to any primitive", s)
		}
	}
}

func TestPrimitive_ListScopes_Completeness(t *testing.T) {
	scopesToPrimitive := make(map[scope.Scope]Primitive)
	for p := Unknown + 1; p < maxPrimitive; p++ {
		scopes := p.ListScopes()
		require.GreaterOrEqual(t, len(scopes), 1, "Primitive %v should have at least one scope", p)
		for _, s := range scopes {
			if existingPrimitive, exists := scopesToPrimitive[s]; exists {
				t.Errorf("Scope %v is listed under multiple primitives: %v and %v", s, existingPrimitive, p)
			} else {
				scopesToPrimitive[s] = p
			}
		}
	}

	// Verify that every scope maps to a primitive
	for _, s := range scope.ListScopes() {
		if p, exists := scopesToPrimitive[s]; !exists {
			t.Errorf("Scope %v does not map to any primitive", s)
		} else {
			require.Equal(t, p, GetPrimitive(s), "GetPrimitive should return the same primitive as ListScopes for scope %v", s)
		}
	}
}
