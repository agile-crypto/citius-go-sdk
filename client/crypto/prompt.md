The next set of subtasks will aim at removing protobuf types from SDK types related to `Sign` and `Verify` requests/response.

**Subtask 1: Refactor `SignRequest` and `VerifyRequest`**
External methods and values of `EncryptRequest` and `DecryptRequest` expose no dependencies on protobuf types. 
TASK: Modify the signature of exported methods of `SignRequest` so that they have no dependency on protobuf types. Similary to `EncryptRequest`, the WithXXX methods that set the `inner.ScopeParams` field must be renamed to WithXXXParams, and take as argument simple values (eg. a string for domain). Vendor-related function must use the helper method `vendorParamsToProto` whenever applciable. Similar changes must be applied to `VerifyRequest`, that must also be constructed with the SDK-layer `Metadata` struct.

**Subtask 2: Update `Client`**
TASK: Define a SDK-layer `SignResponse` and `VerifyResponse` with no exported method/field with protobuf dependencies. Update the `Client` accordingly.

Perform the 2 tasks at once.