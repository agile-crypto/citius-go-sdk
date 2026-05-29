package common

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrimitiveSpecificProperties_Validation(t *testing.T) {
	tc := []struct {
		name           string
		opts           []Option
		expectError    bool
		expectedResult PrimitiveSpecificProperties
	}{
		{
			name:           "no options",
			opts:           []Option{},
			expectError:    false,
			expectedResult: nil,
		},
		{
			name:        "only signature options",
			opts:        []Option{WithNonMalleable(), WithDeterministic()},
			expectError: false,
			expectedResult: &SignatureProperties{
				NonMalleable:  true,
				Deterministic: true,
			},
		},
		{
			name:        "only AEAD options",
			opts:        []Option{WithNonceMisuseResistance()},
			expectError: false,
			expectedResult: &AEADProperties{
				NonceMisuseResistant: true,
			},
		},
		{
			name:        "only Key Agreement options",
			opts:        []Option{WithForwardSecrecy()},
			expectError: false,
			expectedResult: &KeyAgreementProperties{
				ForwardSecrecy: true,
			},
		},
		{
			name:        "only KDF options",
			opts:        []Option{WithMemoryHard()},
			expectError: false,
			expectedResult: &KDFProperties{
				MemoryHard: true,
			},
		},
		{
			name:           "mismatching primitive and options",
			opts:           []Option{WithNonMalleable(), WithNonceMisuseResistance()},
			expectError:    true,
			expectedResult: nil,
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			result, err := NewPrimitiveSpecificProperties(tt.opts...)
			if tt.expectError {
				require.Error(t, err, "Expected error but got none")
			} else {
				require.NoError(t, err, "Unexpected error: %v", err)
			}
			require.Equal(t, tt.expectedResult, result, "Expected result does not match actual result")
		})
	}
}
