package crypto

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// ── Roundtrip: proto → Metadata → proto ───────────────────────────────────────

// wrapProto creates a Metadata directly from an OperationMetadata (package-internal).
// This is used to test the proto → Metadata → proto roundtrip.
func wrapProto(m *messages.OperationMetadata) *Metadata {
	return &Metadata{inner: m}
}

func TestMetadata_Roundtrip_NoParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 3,
		ApiVersion: "1.0",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_NoOutput{
				NoOutput: &messages.NoAlgorithmOutput{},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_AEADParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion:  1,
		ApiVersion:  "1.0",
		UserContext: map[string]string{"k": "v"},
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_AeadOutput{
				AeadOutput: &messages.AeadOutput{
					Nonce:          []byte("nonce-bytes"),
					TagLengthBytes: 16,
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_StreamCipherParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 2,
		ApiVersion: "1.1",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_StreamCipherOutput{
				StreamCipherOutput: &messages.StreamCipherOutput{
					Nonce:        []byte("stream-nonce"),
					BlockCounter: []byte("counter"),
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_BlockCipherParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 1,
		ApiVersion: "1.0",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_BlockCipherOutput{
				BlockCipherOutput: &messages.BlockCipherOutput{
					Iv: []byte("iv-bytes-here!!"),
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_CounterModeParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 1,
		ApiVersion: "1.0",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_CounterModeOutput{
				CounterModeOutput: &messages.CounterModeOutput{
					CounterBlock: []byte("counter-block!!!"),
					CounterBits:  32,
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_KDFParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 1,
		ApiVersion: "1.0",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_KdfOutput{
				KdfOutput: &messages.KdfOutput{
					Salt: []byte("salt-bytes"),
					Iv:   []byte("iv-bytes"),
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

func TestMetadata_Roundtrip_VendorParams(t *testing.T) {
	original := &messages.OperationMetadata{
		KeyVersion: 1,
		ApiVersion: "1.0",
		ProviderOutput: &messages.ProviderOutput{
			AlgorithmOutput: &messages.ProviderOutput_VendorOutput{
				VendorOutput: &messages.VendorOutput{
					Parameters: map[string][]byte{
						"param1": []byte("value1"),
						"param2": []byte("value2"),
					},
				},
			},
		},
	}
	assert.True(t, proto.Equal(original, wrapProto(original).build()))
}

// ── Builder API + Getters ─────────────────────────────────────────────────────

func TestNewMetadata_BasicGetters(t *testing.T) {
	m := NewMetadata(7, "2.0")
	assert.Equal(t, uint32(7), m.GetKeyVersion())
	assert.Equal(t, "2.0", m.GetAPIVersion())
	assert.Nil(t, m.GetUserContext())
}

func TestMetadata_WithUserContext(t *testing.T) {
	ctx := map[string]string{"env": "prod", "region": "us-east"}
	m := NewMetadata(1, "1.0").WithUserContext(ctx)
	assert.Equal(t, ctx, m.GetUserContext())
}

func TestMetadata_WithAEADParams(t *testing.T) {
	nonce := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c}
	tagLen := uint32(16)

	m := NewMetadata(1, "1.0").WithAEADParams(nonce, tagLen)

	gotNonce, gotTag, ok := m.GetAEADParams()
	require.True(t, ok, "GetAEADParams() ok = false")
	assert.Equal(t, nonce, gotNonce)
	assert.Equal(t, tagLen, gotTag)

	// Other getters must return no-match
	_, _, ok = m.GetStreamCipherParams()
	assert.False(t, ok)
	_, ok = m.GetBlockCipherParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	aeadOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_AeadOutput)
	require.True(t, ok)
	assert.Equal(t, nonce, aeadOut.AeadOutput.Nonce)
	assert.Equal(t, tagLen, aeadOut.AeadOutput.TagLengthBytes)
}

func TestMetadata_WithStreamCipherParams(t *testing.T) {
	nonce := []byte("stream-nonce")
	counter := []byte("block-counter")

	m := NewMetadata(1, "1.0").WithStreamCipherParams(nonce, counter)

	gotNonce, gotCounter, ok := m.GetStreamCipherParams()
	require.True(t, ok, "GetStreamCipherParams() ok = false")
	assert.Equal(t, nonce, gotNonce)
	assert.Equal(t, counter, gotCounter)

	_, _, ok = m.GetAEADParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	scOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_StreamCipherOutput)
	require.True(t, ok)
	assert.Equal(t, nonce, scOut.StreamCipherOutput.Nonce)
	assert.Equal(t, counter, scOut.StreamCipherOutput.BlockCounter)
}

func TestMetadata_WithBlockCipherParams(t *testing.T) {
	iv := []byte("initialization-v")

	m := NewMetadata(1, "1.0").WithBlockCipherParams(iv)

	gotIV, ok := m.GetBlockCipherParams()
	require.True(t, ok, "GetBlockCipherParams() ok = false")
	assert.Equal(t, iv, gotIV)

	_, _, ok = m.GetAEADParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	bcOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_BlockCipherOutput)
	require.True(t, ok)
	assert.Equal(t, iv, bcOut.BlockCipherOutput.Iv)
}

func TestMetadata_WithCounterModeParams(t *testing.T) {
	counterBlock := []byte("counter-block!!!")
	counterBits := uint32(32)

	m := NewMetadata(1, "1.0").WithCounterModeParams(counterBlock, counterBits)

	gotBlock, gotBits, ok := m.GetCounterModeParams()
	require.True(t, ok, "GetCounterModeParams() ok = false")
	assert.Equal(t, counterBlock, gotBlock)
	assert.Equal(t, counterBits, gotBits)

	_, _, ok = m.GetAEADParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	cmOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_CounterModeOutput)
	require.True(t, ok)
	assert.Equal(t, counterBlock, cmOut.CounterModeOutput.CounterBlock)
	assert.Equal(t, counterBits, cmOut.CounterModeOutput.CounterBits)
}

func TestMetadata_WithKDFParams(t *testing.T) {
	salt := []byte("some-salt-bytes!")
	iv := []byte("some-iv-bytes!!!")

	m := NewMetadata(1, "1.0").WithKDFParams(salt, iv)

	gotSalt, gotIV, ok := m.GetKDFParams()
	require.True(t, ok, "GetKDFParams() ok = false")
	assert.Equal(t, salt, gotSalt)
	assert.Equal(t, iv, gotIV)

	_, _, ok = m.GetAEADParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	kdfOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_KdfOutput)
	require.True(t, ok)
	assert.Equal(t, salt, kdfOut.KdfOutput.Salt)
	assert.Equal(t, iv, kdfOut.KdfOutput.Iv)
}

func TestMetadata_WithVendorParams(t *testing.T) {
	params := map[string][]byte{
		"key1": []byte("value1"),
		"key2": []byte("value2"),
	}

	m := NewMetadata(1, "1.0").WithVendorParams(params)

	gotParams, ok := m.GetVendorParams()
	require.True(t, ok, "GetVendorParams() ok = false")
	assert.Equal(t, params, gotParams)

	_, _, ok = m.GetAEADParams()
	assert.False(t, ok)

	// build() roundtrip
	built := m.build()
	vOut, ok := built.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_VendorOutput)
	require.True(t, ok)
	assert.Equal(t, params, vOut.VendorOutput.Parameters)
}

// ── GetSystemParamsJSON ───────────────────────────────────────────────────────

func mustUnmarshalJSON(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(data, &m))
	return m
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestMetadata_GetSystemParamsJSON_NoOutput(t *testing.T) {
	m := NewMetadata(1, "1.0")
	data, err := m.GetSystemParamsJSON()
	require.NoError(t, err)
	got := mustUnmarshalJSON(t, data)
	assert.Empty(t, got, "NoAlgorithmOutput should produce empty JSON object")
}

func TestMetadata_GetSystemParamsJSON_AEAD(t *testing.T) {
	nonce := []byte{0x01, 0x02, 0x03}
	tagLen := uint32(12)

	data, err := NewMetadata(1, "1.0").WithAEADParams(nonce, tagLen).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	assert.Equal(t, b64(nonce), got["nonce"], "nonce mismatch")
	assert.Equal(t, float64(tagLen), got["tag_length_bytes"], "tag_length_bytes mismatch")
}

func TestMetadata_GetSystemParamsJSON_StreamCipher(t *testing.T) {
	nonce := []byte("stream-nonce")
	counter := []byte("blk-ctr")

	data, err := NewMetadata(1, "1.0").WithStreamCipherParams(nonce, counter).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	assert.Equal(t, b64(nonce), got["nonce"], "nonce mismatch")
	assert.Equal(t, b64(counter), got["block_counter"], "block_counter mismatch")
}

func TestMetadata_GetSystemParamsJSON_BlockCipher(t *testing.T) {
	iv := []byte("iv-bytes-here!!!")

	data, err := NewMetadata(1, "1.0").WithBlockCipherParams(iv).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	assert.Equal(t, b64(iv), got["iv"], "iv mismatch")
}

func TestMetadata_GetSystemParamsJSON_CounterMode(t *testing.T) {
	counterBlock := []byte("counter-block!!!")
	counterBits := uint32(64)

	data, err := NewMetadata(1, "1.0").WithCounterModeParams(counterBlock, counterBits).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	assert.Equal(t, b64(counterBlock), got["counter_block"], "counter_block mismatch")
	assert.Equal(t, float64(counterBits), got["counter_bits"], "counter_bits mismatch")
}

func TestMetadata_GetSystemParamsJSON_KDF(t *testing.T) {
	salt := []byte("some-random-salt")
	iv := []byte("some-random-iv!!")

	data, err := NewMetadata(1, "1.0").WithKDFParams(salt, iv).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	assert.Equal(t, b64(salt), got["salt"], "salt mismatch")
	assert.Equal(t, b64(iv), got["iv"], "iv mismatch")
}

func TestMetadata_GetSystemParamsJSON_Vendor(t *testing.T) {
	params := map[string][]byte{
		"algo-param": []byte("algo-value"),
	}

	data, err := NewMetadata(1, "1.0").WithVendorParams(params).GetSystemParamsJSON()
	require.NoError(t, err)

	got := mustUnmarshalJSON(t, data)
	paramsJSON, ok := got["parameters"].(map[string]any)
	require.True(t, ok, "expected 'parameters' to be a JSON object")
	assert.Equal(t, b64([]byte("algo-value")), paramsJSON["algo-param"])
}
