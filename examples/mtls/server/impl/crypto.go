package impl

import (
	"context"
	"log"

	messages "github.com/agile-crypto/citius-api-go/gen/go/messages"
)

func (s *Server) Encrypt(ctx context.Context, req *messages.EncryptRequest) (*messages.EncryptResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Encrypt request received {key: %s, plaintext: %s}", req.KeyName, string(req.Plaintext))
	return &messages.EncryptResponse{}, nil
}

func (s *Server) Decrypt(ctx context.Context, req *messages.DecryptRequest) (*messages.DecryptResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Decrypt request received {key: %s, ciphertext: %s}", req.KeyName, string(req.Ciphertext))
	return &messages.DecryptResponse{}, nil
}

func (s *Server) Sign(ctx context.Context, req *messages.SignRequest) (*messages.SignResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Sign request received {key: %s, message: %s}", req.KeyName, string(req.Input))
	return &messages.SignResponse{}, nil
}

func (s *Server) Verify(ctx context.Context, req *messages.VerifyRequest) (*messages.VerifyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Verify request received {key: %s, message: %s, signature: %s}", req.KeyName, string(req.Input), string(req.Signature))
	return &messages.VerifyResponse{}, nil
}

func (s *Server) DigestSign(ctx context.Context, req *messages.DigestSignRequest) (*messages.DigestSignResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("DigestSign request received {key: %s, digest: %s}", req.KeyName, string(req.Digest))
	return &messages.DigestSignResponse{}, nil
}

func (s *Server) DigestVerify(ctx context.Context, req *messages.DigestVerifyRequest) (*messages.DigestVerifyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("DigestVerify request received {key: %s, digest: %s, signature: %s}", req.KeyName, string(req.Digest), string(req.Signature))
	return &messages.DigestVerifyResponse{}, nil
}

func (s *Server) GenerateMAC(ctx context.Context, req *messages.GenerateMACRequest) (*messages.GenerateMACResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("GenerateMAC request received {key: %s, message: %s}", req.KeyName, string(req.Message))
	return &messages.GenerateMACResponse{}, nil
}

func (s *Server) VerifyMAC(ctx context.Context, req *messages.VerifyMACRequest) (*messages.VerifyMACResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("VerifyMAC request received {key: %s, message: %s, mac: %s}", req.KeyName, string(req.Message), string(req.Mac))
	return &messages.VerifyMACResponse{}, nil
}

func (s *Server) Digest(ctx context.Context, req *messages.DigestRequest) (*messages.DigestResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Digest request received {message: %s}", string(req.Data))
	return &messages.DigestResponse{}, nil
}

func (s *Server) Xof(ctx context.Context, req *messages.XofRequest) (*messages.XofResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Xof request received {message: %s, output_length: %db}", string(req.Data), req.OutputLengthBytes)
	return &messages.XofResponse{}, nil
}

func (s *Server) GenerateRandom(ctx context.Context, req *messages.GenerateRandomRequest) (*messages.GenerateRandomResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("GenerateRandom request received {length: %d}", req.NumBytes)
	return &messages.GenerateRandomResponse{}, nil
}

func (s *Server) SeedRandom(ctx context.Context, req *messages.SeedRandomRequest) (*messages.SeedRandomResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("SeedRandom request received {seed: %s}", string(req.Seed))
	return &messages.SeedRandomResponse{}, nil
}

func (s *Server) VerifyWithPublicKey(ctx context.Context, req *messages.VerifyWithPublicKeyRequest) (*messages.VerifyWithPublicKeyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("VerifyWithPublicKey request received {template: %s, format: %s, message: %s, signature: %s}", req.TemplateId, req.PublicKeyFormat, string(req.Input), string(req.Signature))
	return &messages.VerifyWithPublicKeyResponse{}, nil
}
