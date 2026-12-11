package localapi

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	controlplanev1 "github.com/sysarmor/sysarmor-next-project/packages/contracts/proto/controlplane/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
)

func TestLocalControlAcceptsLoopbackTCPAndRejectsExternalBind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := reservation.Addr().(*net.TCPAddr).Port
	if err := reservation.Close(); err != nil {
		t.Fatal(err)
	}
	handler := controlplanev1.UnimplementedAgentControlPlaneServiceServer{}
	server := New("tcp://127.0.0.1:"+strconv.Itoa(port), handler, nil)
	stop, err := server.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dialCancel()
	conn, err := grpc.DialContext(dialCtx, "passthrough:///127.0.0.1:"+strconv.Itoa(port),
		grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithBlock())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := controlplanev1.NewAgentControlPlaneServiceClient(conn)
	_, err = client.Health(dialCtx, &controlplanev1.HealthRequest{})
	if status.Code(err) != codes.Unimplemented {
		t.Fatalf("Health error=%v, want Unimplemented", err)
	}

	external := New("tcp://0.0.0.0:19443", handler, nil)
	if _, err := external.Start(ctx); err == nil {
		t.Fatal("expected non-loopback local control bind to be rejected")
	}
}
