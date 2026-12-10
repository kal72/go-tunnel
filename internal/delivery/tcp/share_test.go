package tunnel

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	domainTunnel "gotunnel/internal/domain/tunnel"
	domainUser "gotunnel/internal/domain/user"
	"gotunnel/internal/shared/protocol"
	mockSetting "gotunnel/internal/usecase/setting/mocks"
	mockTunnel "gotunnel/internal/usecase/tunnel/mocks"
	mockUser "gotunnel/internal/usecase/user/mocks"
)

func TestIsValidShareName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		input string
		want  bool
	}{
		{name: "valid simple", input: "office-lan", want: true},
		{name: "valid hyphen underscore digits", input: "home-lab_01", want: true},
		{name: "empty", input: "", want: false},
		{name: "contains slash", input: "home/lab", want: false},
		{name: "contains space", input: "my office", want: false},
		{name: "contains colon", input: "user:office-lan", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isValidShareName(tt.input))
		})
	}
}

func startTestShareServer(t *testing.T) (*Server, *mockUser.MockAuthUsecase, *mockTunnel.MockTunnelUsecase, *mockSetting.MockSettingUsecase, string) {
	t.Helper()

	authUC := new(mockUser.MockAuthUsecase)
	tunnelUC := new(mockTunnel.MockTunnelUsecase)
	settingUC := new(mockSetting.MockSettingUsecase)

	srv, err := NewServerJWT("secret", nil, "gw.local", "", tunnelUC, authUC, settingUC)
	require.NoError(t, err)
	srv.heartbeatInterval = 10 * time.Second

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go srv.serveListener(ln)
	return srv, authUC, tunnelUC, settingUC, ln.Addr().String()
}

func dialShareClient(t *testing.T, addr string) (*yamux.Session, *yamux.Stream) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	require.NoError(t, err)
	sess, err := yamux.Client(conn, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })

	ctrl, err := sess.OpenStream()
	require.NoError(t, err)
	return sess, ctrl
}

func TestServer_ShareProviderAndConsumerBridge(t *testing.T) {
	t.Parallel()

	_, authUC, tunnelUC, settingUC, addr := startTestShareServer(t)

	alice := &domainUser.User{ID: uuid.New(), Username: "alice", Role: 0}
	bob := &domainUser.User{ID: uuid.New(), Username: "bob", Role: 0}
	admin := &domainUser.User{ID: uuid.New(), Username: "admin", Role: 1}

	authUC.On("VerifyToken", mock.Anything, "alice-tok").Return(alice, nil)
	authUC.On("VerifyToken", mock.Anything, "bob-tok").Return(bob, nil)
	authUC.On("VerifyToken", mock.Anything, "admin-tok").Return(admin, nil)
	settingUC.On("GetMaxTunnelsPerUser", mock.Anything, 5).Return(5)
	tunnelUC.On("RegisterTunnel", mock.Anything, mock.Anything, mock.MatchedBy(func(info domainTunnel.TunnelInfo) bool {
		return info.ClientName == "alice" && len(info.Hosts) == 1 && info.Hosts[0] == "share://office-lan"
	})).Return(nil)
	tunnelUC.On("UnregisterTunnel", mock.Anything, mock.Anything).Return(nil)

	// 1. Register provider as alice.
	providerSess, providerCtrl := dialShareClient(t, addr)
	require.NoError(t, protocol.SendJSON(providerCtrl, protocol.ShareRegisterMessage{
		Type:       protocol.MsgTypeRegisterShare,
		ShareName:  "office-lan",
		ClientName: "office-lan",
		AuthToken:  "alice-tok",
	}))
	ack, err := protocol.ReadJSON(providerCtrl)
	require.NoError(t, err)
	require.Equal(t, true, ack["ok"])

	// Start provider stream handler that echoes target + payload.
	go func() {
		for {
			st, accErr := providerSess.AcceptStream()
			if accErr != nil {
				return
			}
			go func(s *yamux.Stream) {
				defer func() { _ = s.Close() }()
				target, hdrErr := protocol.ReadDataHeader(s)
				if hdrErr != nil {
					return
				}
				_ = protocol.WriteDialStatus(s, true, "")
				buf := make([]byte, 64)
				n, _ := s.Read(buf)
				_, _ = io.WriteString(s, target+"|"+string(buf[:n]))
			}(st)
		}
	}()

	// 2. Duplicate share registration by same user must fail.
	_, dupCtrl := dialShareClient(t, addr)
	require.NoError(t, protocol.SendJSON(dupCtrl, protocol.ShareRegisterMessage{
		Type:      protocol.MsgTypeRegisterShare,
		ShareName: "office-lan",
		AuthToken: "alice-tok",
	}))
	dupAck, err := protocol.ReadJSON(dupCtrl)
	require.NoError(t, err)
	assert.Equal(t, false, dupAck["ok"])

	// 3. Non-admin different user (bob) must be rejected.
	_, bobCtrl := dialShareClient(t, addr)
	require.NoError(t, protocol.SendJSON(bobCtrl, protocol.ShareConnectMessage{
		Type:      protocol.MsgTypeConnectShare,
		ShareName: "office-lan",
		AuthToken: "bob-tok",
	}))
	bobAck, err := protocol.ReadJSON(bobCtrl)
	require.NoError(t, err)
	assert.Equal(t, false, bobAck["ok"])

	// 4. Owner (alice) connects and relays data end-to-end.
	aliceConsumer, aliceCtrl := dialShareClient(t, addr)
	require.NoError(t, protocol.SendJSON(aliceCtrl, protocol.ShareConnectMessage{
		Type:      protocol.MsgTypeConnectShare,
		ShareName: "office-lan",
		AuthToken: "alice-tok",
	}))
	aliceAck, err := protocol.ReadJSON(aliceCtrl)
	require.NoError(t, err)
	require.Equal(t, true, aliceAck["ok"])

	stream, err := aliceConsumer.OpenStream()
	require.NoError(t, err)
	require.NoError(t, protocol.WriteDataHeader(stream, "192.168.1.1:80"))
	require.NoError(t, protocol.ReadDialStatus(stream))
	_, err = io.WriteString(stream, "hello-lan")
	require.NoError(t, err)

	resp, err := io.ReadAll(stream)
	require.NoError(t, err)
	assert.Equal(t, "192.168.1.1:80|hello-lan", string(resp))

	// 5. Admin can also connect to alice's share.
	_, adminCtrl := dialShareClient(t, addr)
	require.NoError(t, protocol.SendJSON(adminCtrl, protocol.ShareConnectMessage{
		Type:      protocol.MsgTypeConnectShare,
		ShareName: "office-lan",
		AuthToken: "admin-tok",
	}))
	adminAck, err := protocol.ReadJSON(adminCtrl)
	require.NoError(t, err)
	assert.Equal(t, true, adminAck["ok"])
}
