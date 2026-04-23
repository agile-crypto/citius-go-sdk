package impl

import (
	"context"
	"log"

	"github.ibm.com/citius/go-sdk/gen/go/messages"
	"github.ibm.com/citius/go-sdk/gen/go/services"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type CryptoServer struct {
	services.UnsafeCryptoServiceServer
	AuthorizeToken func(string) bool
}

var _ services.CryptoServiceServer = (*CryptoServer)(nil)

func (s *CryptoServer) authRequest(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "no metadata")
	}
	vals := md.Get("authorization")
	if len(vals) == 0 {
		return status.Error(codes.Unauthenticated, "missing authorization header")
	}
	receivedToken := vals[0][len("Bearer "):]
	if !s.AuthorizeToken(receivedToken) {
		return status.Error(codes.Unauthenticated, "invalid token")
	}
	return nil
}

func (s *CryptoServer) Encrypt(ctx context.Context, req *messages.EncryptRequest) (*messages.EncryptResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Encrypt request received {key: %s, plaintext: %s}", req.KeyName, string(req.Plaintext))
	return &messages.EncryptResponse{}, nil
}

func (s *CryptoServer) Decrypt(ctx context.Context, req *messages.DecryptRequest) (*messages.DecryptResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Decrypt request received {key: %s, ciphertext: %s}", req.KeyName, string(req.Ciphertext))
	return &messages.DecryptResponse{}, nil
}

func (s *CryptoServer) Sign(ctx context.Context, req *messages.SignRequest) (*messages.SignResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Sign request received {key: %s, message: %s}", req.KeyName, string(req.Input))
	return &messages.SignResponse{}, nil
}

func (s *CryptoServer) Verify(ctx context.Context, req *messages.VerifyRequest) (*messages.VerifyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Verify request received {key: %s, message: %s, signature: %s}", req.KeyName, string(req.Input), string(req.Signature))
	return &messages.VerifyResponse{}, nil
}

func (s *CryptoServer) DigestSign(ctx context.Context, req *messages.DigestSignRequest) (*messages.DigestSignResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("DigestSign request received {key: %s, digest: %s}", req.KeyName, string(req.Digest))
	return &messages.DigestSignResponse{}, nil
}

func (s *CryptoServer) DigestVerify(ctx context.Context, req *messages.DigestVerifyRequest) (*messages.DigestVerifyResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("DigestVerify request received {key: %s, digest: %s, signature: %s}", req.KeyName, string(req.Digest), string(req.Signature))
	return &messages.DigestVerifyResponse{}, nil
}

func (s *CryptoServer) GenerateMAC(ctx context.Context, req *messages.GenerateMACRequest) (*messages.GenerateMACResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("GenerateMAC request received {key: %s, message: %s}", req.KeyName, string(req.Message))
	return &messages.GenerateMACResponse{}, nil
}

func (s *CryptoServer) VerifyMAC(ctx context.Context, req *messages.VerifyMACRequest) (*messages.VerifyMACResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("VerifyMAC request received {key: %s, message: %s, mac: %s}", req.KeyName, string(req.Message), string(req.Mac))
	return &messages.VerifyMACResponse{}, nil
}

func (s *CryptoServer) Digest(ctx context.Context, req *messages.DigestRequest) (*messages.DigestResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Digest request received {message: %s}", string(req.Data))
	return &messages.DigestResponse{}, nil
}

func (s *CryptoServer) Xof(ctx context.Context, req *messages.XofRequest) (*messages.XofResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("Xof request received {message: %s, output_length: %db}", string(req.Data), req.OutputLengthBytes)
	return &messages.XofResponse{}, nil
}

func (s *CryptoServer) GenerateRandom(ctx context.Context, req *messages.GenerateRandomRequest) (*messages.GenerateRandomResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("GenerateRandom request received {length: %d}", req.NumBytes)
	return &messages.GenerateRandomResponse{}, nil
}

func (s *CryptoServer) SeedRandom(ctx context.Context, req *messages.SeedRandomRequest) (*messages.SeedRandomResponse, error) {
	if err := s.authRequest(ctx); err != nil {
		return nil, err
	}
	log.Default().Printf("SeedRandom request received {seed: %s}", string(req.Seed))
	return &messages.SeedRandomResponse{}, nil
}
