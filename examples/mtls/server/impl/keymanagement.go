package impl

import (
	"context"
	"log"

	messages "github.com/agile-crypto/citius-api-go/gen/go/messages"
)

func (s *Server) CreateKey(ctx context.Context, req *messages.CreateKeyRequest) (*messages.CreateKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("CreateKey request received {name: %s}", req.Name)
	return &messages.CreateKeyResponse{}, nil
}

func (s *Server) ReadKey(ctx context.Context, req *messages.ReadKeyRequest) (*messages.ReadKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("ReadKey request received {name: %s}", req.Name)
	return &messages.ReadKeyResponse{}, nil
}

func (s *Server) ListKeys(ctx context.Context, req *messages.ListKeysRequest) (*messages.ListKeysResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("ListKeys request received")
	return &messages.ListKeysResponse{}, nil
}

func (s *Server) DeleteKey(ctx context.Context, req *messages.DeleteKeyRequest) (*messages.DeleteKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("DeleteKey request received {name: %s}", req.Name)
	return &messages.DeleteKeyResponse{}, nil
}

func (s *Server) RotateKey(ctx context.Context, req *messages.RotateKeyRequest) (*messages.RotateKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("RotateKey request received {name: %s}", req.Name)
	return &messages.RotateKeyResponse{}, nil
}

func (s *Server) TransformKey(ctx context.Context, req *messages.TransformKeyRequest) (*messages.TransformKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("TransformKey request received {name: %s}", req.Name)
	return &messages.TransformKeyResponse{}, nil
}

func (s *Server) UpdateKeyPolicy(ctx context.Context, req *messages.UpdateKeyPolicyRequest) (*messages.UpdateKeyPolicyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("UpdateKeyPolicy request received {name: %s}", req.Name)
	return &messages.UpdateKeyPolicyResponse{}, nil
}

func (s *Server) MigrateKey(ctx context.Context, req *messages.MigrateKeyRequest) (*messages.MigrateKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("MigrateKey request received {name: %s}", req.Name)
	return &messages.MigrateKeyResponse{}, nil
}

func (s *Server) ValidateKeyOperation(ctx context.Context, req *messages.ValidateKeyOperationRequest) (*messages.ValidateKeyOperationResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("ValidateKeyOperation request received {name: %s}", req.Name)
	return &messages.ValidateKeyOperationResponse{}, nil
}

func (s *Server) ExportKey(ctx context.Context, req *messages.ExportKeyRequest) (*messages.ExportKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("ExportKey request received {name: %s}", req.Name)
	return &messages.ExportKeyResponse{}, nil
}

func (s *Server) ImportKey(ctx context.Context, req *messages.ImportKeyRequest) (*messages.ImportKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("ImportKey request received {name: %s}", req.Name)
	return &messages.ImportKeyResponse{}, nil
}

func (s *Server) UpdateKeyState(ctx context.Context, req *messages.UpdateKeyStateRequest) (*messages.UpdateKeyStateResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("UpdateKeyState request received {name: %s, target_state: %s}", req.Name, req.TargetState)
	return &messages.UpdateKeyStateResponse{}, nil
}
