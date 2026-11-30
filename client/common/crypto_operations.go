package common

import "github.com/agile-crypto/citius-api-go/gen/go/types"

// CryptoOperation is the SDK-level counterpart of the proto CryptoOperation enum.
type CryptoOperation int32

const (
	CryptoOperationUnspecified       CryptoOperation = 0
	CryptoOperationCreateKey         CryptoOperation = 1
	CryptoOperationReadKey           CryptoOperation = 2
	CryptoOperationDeleteKey         CryptoOperation = 3
	CryptoOperationRotateKey         CryptoOperation = 4
	CryptoOperationTransformKey      CryptoOperation = 5
	CryptoOperationImportKey         CryptoOperation = 6
	CryptoOperationExportKey         CryptoOperation = 7
	CryptoOperationUpdateKeyPolicy   CryptoOperation = 8
	CryptoOperationUpdateKeyProvider CryptoOperation = 9
	CryptoOperationMigrateKey        CryptoOperation = 110
	CryptoOperationEncrypt           CryptoOperation = 10
	CryptoOperationDecrypt           CryptoOperation = 11
	CryptoOperationSign              CryptoOperation = 20
)

func CryptoOperationFromProto(op types.CryptoOperation) CryptoOperation {
	return CryptoOperation(op)
}

func (op CryptoOperation) ToProto() types.CryptoOperation {
	return types.CryptoOperation(op)
}
