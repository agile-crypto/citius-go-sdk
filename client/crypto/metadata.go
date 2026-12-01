package crypto

import (
	"encoding/json"
	"fmt"

	"github.com/agile-crypto/citius-api-go/gen/go/messages"
)

// –– Operation Metadata ––––––––––––––––––––––––––––––––––––––––––––––––––––––
// Convenience methods for compatibility with other APIs to create metadata
// from existign system-generated values, typically obtained through other APIs.

type Metadata struct {
	inner *messages.OperationMetadata
}

// Optional extension of the SDK: define convenience methods for building and reading Metadata
//
//
// func NewAEADMetadata(aad []byte) *Metadata {

// Creates an instance of metadata for the provided key version and API version,
// with no system-generated parameters or user context by default.
// The provider output in the metadata contains the system-generated parameters
// used by the provider to perform an operation.
//
// System-generated parameters must be set explicitly via the With*Params methods,
// and user context must be set explicitly via WithUserContext.
func NewMetadata(keyVersion uint32, apiVersion string) *Metadata {
	return &Metadata{
		inner: &messages.OperationMetadata{
			KeyVersion: keyVersion,
			ApiVersion: apiVersion,
			ProviderOutput: &messages.ProviderOutput{
				AlgorithmOutput: &messages.ProviderOutput_NoOutput{
					NoOutput: &messages.NoAlgorithmOutput{},
				},
			},
		},
	}
}

// WithUserContext sets the user context key-value pairs in the Metadata.
func (m *Metadata) WithUserContext(userContext map[string]string) *Metadata {
	m.inner.UserContext = userContext
	return m
}

// Set the given AEAD-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithAEADParams(nonce []byte, tagByteLength uint32) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_AeadOutput{
			AeadOutput: &messages.AeadOutput{
				Nonce:          nonce,
				TagLengthBytes: tagByteLength,
			},
		},
	}
	return m
}

// Set the given stream cipher-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithStreamCipherParams(nonce []byte, blockCounter []byte) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_StreamCipherOutput{
			StreamCipherOutput: &messages.StreamCipherOutput{
				Nonce:        nonce,
				BlockCounter: blockCounter,
			},
		},
	}
	return m
}

// Set the given block cipher-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithBlockCipherParams(iv []byte) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_BlockCipherOutput{
			BlockCipherOutput: &messages.BlockCipherOutput{
				Iv: iv,
			},
		},
	}
	return m
}

// Set the given counter mode-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithCounterModeParams(counterBlock []byte, counterBits uint32) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_CounterModeOutput{
			CounterModeOutput: &messages.CounterModeOutput{
				CounterBlock: counterBlock,
				CounterBits:  counterBits,
			},
		},
	}
	return m
}

// Set the given KDF-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithKDFParams(salt []byte, iv []byte) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_KdfOutput{
			KdfOutput: &messages.KdfOutput{
				Salt: salt,
				Iv:   iv,
			},
		},
	}
	return m
}

// WithVendorParams sets the given vendor-specific parameters as system-generated parameters in this metadata.
func (m *Metadata) WithVendorParams(vendorParams map[string][]byte) *Metadata {
	m.inner.ProviderOutput = &messages.ProviderOutput{
		AlgorithmOutput: &messages.ProviderOutput_VendorOutput{
			VendorOutput: &messages.VendorOutput{
				Parameters: vendorParams,
			},
		},
	}
	return m
}

func (m *Metadata) build() *messages.OperationMetadata {
	return m.inner
}

// –– Getters to read metadata fields

func (m *Metadata) GetKeyVersion() uint32 {
	return m.inner.KeyVersion
}

func (m *Metadata) GetAPIVersion() string {
	return m.inner.ApiVersion
}

func (m *Metadata) GetUserContext() map[string]string {
	return m.inner.UserContext
}

// Returns the AEAD-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetAEADParams() (nonce []byte, tagByteLength uint32, ok bool) {
	if m.inner.ProviderOutput != nil {
		if aeadOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_AeadOutput); ok {
			return aeadOutput.AeadOutput.Nonce, aeadOutput.AeadOutput.TagLengthBytes, true
		}
	}
	return nil, 0, false
}

// Returns the stream cipher-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetStreamCipherParams() (nonce []byte, blockCounter []byte, ok bool) {
	if m.inner.ProviderOutput != nil {
		if scOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_StreamCipherOutput); ok {
			return scOutput.StreamCipherOutput.Nonce, scOutput.StreamCipherOutput.BlockCounter, true
		}
	}
	return nil, nil, false
}

// Returns the block cipher-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetBlockCipherParams() (iv []byte, ok bool) {
	if m.inner.ProviderOutput != nil {
		if bcOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_BlockCipherOutput); ok {
			return bcOutput.BlockCipherOutput.Iv, true
		}
	}
	return nil, false
}

// Returns the counter mode-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetCounterModeParams() (counterBlock []byte, counterBits uint32, ok bool) {
	if m.inner.ProviderOutput != nil {
		if cmOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_CounterModeOutput); ok {
			return cmOutput.CounterModeOutput.CounterBlock, cmOutput.CounterModeOutput.CounterBits, true
		}
	}
	return nil, 0, false
}

// Returns the KDF-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetKDFParams() (salt []byte, iv []byte, ok bool) {
	if m.inner.ProviderOutput != nil {
		if kdfOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_KdfOutput); ok {
			return kdfOutput.KdfOutput.Salt, kdfOutput.KdfOutput.Iv, true
		}
	}
	return nil, nil, false
}

// Returns the vendor-specific system-generated parameters contained in this metadata, along with a boolean
// indicating whether they were found.
func (m *Metadata) GetVendorParams() (vendorParams map[string][]byte, ok bool) {
	if m.inner.ProviderOutput != nil {
		if vOutput, ok := m.inner.ProviderOutput.AlgorithmOutput.(*messages.ProviderOutput_VendorOutput); ok {
			return vOutput.VendorOutput.Parameters, true
		}
	}
	return nil, false
}

func (m *Metadata) GetSystemParamsJSON() ([]byte, error) {
	if m.inner.ProviderOutput != nil {
		var toMarshall any
		switch v := m.inner.ProviderOutput.AlgorithmOutput.(type) {
		case *messages.ProviderOutput_NoOutput:
			toMarshall = v.NoOutput
		case *messages.ProviderOutput_AeadOutput:
			toMarshall = v.AeadOutput
		case *messages.ProviderOutput_StreamCipherOutput:
			toMarshall = v.StreamCipherOutput
		case *messages.ProviderOutput_BlockCipherOutput:
			toMarshall = v.BlockCipherOutput
		case *messages.ProviderOutput_CounterModeOutput:
			toMarshall = v.CounterModeOutput
		case *messages.ProviderOutput_KdfOutput:
			toMarshall = v.KdfOutput
		case *messages.ProviderOutput_VendorOutput:
			toMarshall = v.VendorOutput
		default:
			return nil, fmt.Errorf("unknown provider output type: %T", v)
		}
		res, err := json.Marshal(toMarshall)
		if err != nil {
			return nil, fmt.Errorf("error marshalling system-generated parameters to JSON: %w", err)
		}
		return res, nil
	}
	return nil, fmt.Errorf("no provider output found in metadata")
}

func (m *Metadata) ToProto() *messages.OperationMetadata {
	return m.inner
}

func (m *Metadata) FromProto(p *messages.OperationMetadata) {
	m.inner = p
}
