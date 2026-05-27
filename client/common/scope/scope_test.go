package scope

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.ibm.com/citius/go-sdk/gen/go/types"
)

func TestScope_AllScopesCanBeConvertedToString(t *testing.T) {
	for s := Unknown + 1; s < maxScope; s++ {
		require.NotEqual(t, "unknown", s.String(), "Scope %d does not have a string representation", s)
	}
}

func TestScope_AllScopesHaveAProtoRepresentation(t *testing.T) {
	for s := Unknown + 1; s < maxScope; s++ {
		p := s.ToProto()
		require.NotNil(t, p, "Scope %d does not have a proto representation", s)
	}
}

func TestScope_AllScopesCanBeObtainedFormSomeProtoScope(t *testing.T) {
	ls := []struct {
		name        string
		protoMap    map[int32]string
		protoScopFn func(int32) any
	}{
		{
			name:        "SignatureScope",
			protoMap:    types.SignatureScope_name,
			protoScopFn: func(i int32) any { return types.SignatureScope(i) },
		},
		{
			name:        "AeadScope",
			protoMap:    types.AeadScope_name,
			protoScopFn: func(i int32) any { return types.AeadScope(i) },
		},
		{
			name:        "MacScope",
			protoMap:    types.MacScope_name,
			protoScopFn: func(i int32) any { return types.MacScope(i) },
		},
		{
			name:        "KemScope",
			protoMap:    types.KemScope_name,
			protoScopFn: func(i int32) any { return types.KemScope(i) },
		},
		{
			name:        "KeyAgreementScope",
			protoMap:    types.KeyAgreementScope_name,
			protoScopFn: func(i int32) any { return types.KeyAgreementScope(i) },
		},
		{
			name:        "KdfScope",
			protoMap:    types.KdfScope_name,
			protoScopFn: func(i int32) any { return types.KdfScope(i) },
		},
		{
			name:        "HashScope",
			protoMap:    types.HashScope_name,
			protoScopFn: func(i int32) any { return types.HashScope(i) },
		},
		{
			name:        "KeyWrappingScope",
			protoMap:    types.KeyWrappingScope_name,
			protoScopFn: func(i int32) any { return types.KeyWrappingScope(i) },
		},
		{
			name:        "SymmetricCipherScope",
			protoMap:    types.SymmetricCipherScope_name,
			protoScopFn: func(i int32) any { return types.SymmetricCipherScope(i) },
		},
		{
			name:        "DiskEncryptionScope",
			protoMap:    types.DiskEncryptionScope_name,
			protoScopFn: func(i int32) any { return types.DiskEncryptionScope(i) },
		},
		{
			name:        "GenericSecretScope",
			protoMap:    types.GenericSecretScope_name,
			protoScopFn: func(i int32) any { return types.GenericSecretScope(i) },
		},
	}
	collectedScopes := make(map[Scope]bool)
	for _, l := range ls {
		for k, v := range l.protoMap {
			protoScope := l.protoScopFn(k)
			s, ok := FromProto(protoScope)
			if !ok {
				// Cannot parse default "UNSPECIFIED" proto scopes, but that's expected since they don't correspond to any real scope. Just verify that the proto scope name ends with "UNSPECIFIED" to avoid missing any real scopes due to a parsing issue.
				endsWithUnspecified := strings.HasSuffix(v, "UNSPECIFIED")
				require.True(t, endsWithUnspecified, "Failed to obtain scope from proto scope %v", v)
				continue
			}
			require.True(t, ok, "Failed to obtain scope from proto scope %v", v)
			collectedScopes[s] = true
		}
	}
	for s := Unknown + 1; s < maxScope; s++ {
		require.Contains(t, collectedScopes, s, "Scope %d cannot be obtained from any proto scope", s)
		_, ok := collectedScopes[s]
		require.True(t, ok, "Scope %d cannot be obtained from any proto scope", s)
	}
}
