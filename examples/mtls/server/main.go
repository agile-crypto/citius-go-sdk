package main

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"os"

	services "github.com/agile-crypto/citius-api-go/gen/go/services"
	"github.com/agile-crypto/citius-go-sdk-examples/mtls/resources"
	"github.com/agile-crypto/citius-go-sdk-examples/mtls/server/impl"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

const certFile = "server_cert.pem"
const keyFile = "server_key.pem"
const clientCaCertFile = "client_ca_cert.pem"
const static_token = "crypto-test-token"
const addr = "localhost:50051"

func main() {
	log.Printf("Server starting on port %d...", 50051)
	cert, err := tls.LoadX509KeyPair(resources.Path(certFile), resources.Path(keyFile))
	if err != nil {
		log.Fatalf("failed to load key pair: %v", err)
	}

	ca := x509.NewCertPool()
	clientCaCert, err := os.ReadFile(resources.Path(clientCaCertFile))
	if err != nil {
		log.Fatalf("failed to read client CA certificate: %v", err)
	}
	if !ca.AppendCertsFromPEM(clientCaCert) {
		log.Fatalf("failed to append client CA certificate")
	}

	tlsConfig := &tls.Config{
		ClientAuth:   tls.RequireAndVerifyClientCert,
		Certificates: []tls.Certificate{cert},
		ClientCAs:    ca,
	}

	s := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	implServer := &impl.Server{
		AuthorizeToken: func(token string) bool {
			return token == static_token
		},
	}
	services.RegisterCryptoServiceServer(s, implServer)
	services.RegisterKeyManagementServiceServer(s, implServer)
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("failed to listen: %v", err)
	}
	if err := s.Serve(lis); err != nil {
		log.Fatalf("failed to serve: %v", err)
	}
}
