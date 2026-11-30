package impl

import (
	"context"

	services "github.com/agile-crypto/citius-api-go/gen/go/services"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type Server struct {
	services.UnsafeCryptoServiceServer
	services.UnsafeKeyManagementServiceServer
	AuthorizeToken func(string) bool
}

var _ services.CryptoServiceServer = (*Server)(nil)
var _ services.KeyManagementServiceServer = (*Server)(nil)

func (s *Server) authRequest(ctx context.Context) error {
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
