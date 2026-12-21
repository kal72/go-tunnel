package tunnel

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/yamux"
	"go.uber.org/zap"

	domainTunnel "gotunnel/internal/domain/tunnel"
	"gotunnel/internal/shared/netutil"
	"gotunnel/internal/shared/protocol"
)

// ShareSession represents an active private network share provider agent.
type ShareSession struct {
	Connected  time.Time
	Session    *yamux.Session
	Ctrl       *yamux.Stream
	Name       string
	ClientName string
	Username   string
	ClientIP   string
	Role       int16
}

func shareSessionKey(username, shareName string) string {
	return strings.ToLower(username) + ":" + strings.ToLower(shareName)
}

func isValidShareName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		isLower := r >= 'a' && r <= 'z'
		isUpper := r >= 'A' && r <= 'Z'
		isDigit := r >= '0' && r <= '9'
		if !isLower && !isUpper && !isDigit && r != '-' && r != '_' {
			return false
		}
	}
	return true
}

func (s *Server) handleShareProvider(session *yamux.Session, ctrl *yamux.Stream, msg map[string]any, ip string) {
	authToken, _ := protocol.GetString(msg, "auth_token")
	shareName, _ := protocol.GetString(msg, "share_name")
	shareName = strings.TrimSpace(strings.ToLower(shareName))
	clientName, _ := protocol.GetString(msg, "client_name")
	if clientName == "" {
		clientName = shareName
	}

	user, err := s.verifyAuthToken(authToken)
	if err != nil {
		s.logger.Warn("[share] auth failed", zap.String("share_name", shareName), zap.Error(err))
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "auth failed"})
		_ = session.Close()
		return
	}

	if !isValidShareName(shareName) {
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "invalid share name (use a-z, 0-9, -, _)"})
		_ = session.Close()
		return
	}

	if s.settingUsecase != nil {
		maxActive := s.settingUsecase.GetMaxTunnelsPerUser(context.Background(), 5)
		if s.activeTunnelsForUser(user.Username) >= maxActive {
			s.logger.Warn("[share] max active tunnels limit reached", zap.String("username", user.Username))
			_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "max active tunnels limit reached"})
			_ = session.Close()
			return
		}
	}

	ss := &ShareSession{
		Name:       shareName,
		ClientName: clientName,
		Username:   user.Username,
		Role:       user.Role,
		Session:    session,
		Ctrl:       ctrl,
		ClientIP:   ip,
		Connected:  time.Now(),
	}

	key := shareSessionKey(user.Username, shareName)
	s.mu.Lock()
	if s.shareToSes == nil {
		s.shareToSes = make(map[string]*ShareSession)
	}
	if _, exists := s.shareToSes[key]; exists {
		s.mu.Unlock()
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "share already active: " + shareName})
		_ = session.Close()
		return
	}
	s.shareToSes[key] = ss
	s.mu.Unlock()

	s.logger.Info("[share] provider registered", zap.String("share", shareName), zap.String("user", user.Username), zap.String("addr", ip))
	s.updateShareState(ss)
	_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: true})

	go s.runHeartbeat(session, ctrl, func() { s.updateShareState(ss) })

	go func() {
		defer func() { _ = recover() }()
		<-session.CloseChan()
		s.logger.Warn("[share] provider closed", zap.String("share", shareName), zap.String("user", user.Username))
		s.cleanupShare(ss)
	}()
}

func (s *Server) handleShareConsumer(session *yamux.Session, ctrl *yamux.Stream, msg map[string]any, ip string) {
	authToken, _ := protocol.GetString(msg, "auth_token")
	shareName, _ := protocol.GetString(msg, "share_name")
	shareName = strings.TrimSpace(strings.ToLower(shareName))

	user, err := s.verifyAuthToken(authToken)
	if err != nil {
		s.logger.Warn("[share] consumer auth failed", zap.String("share_name", shareName), zap.Error(err))
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "auth failed"})
		_ = session.Close()
		return
	}

	if !isValidShareName(shareName) {
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "invalid share name"})
		_ = session.Close()
		return
	}

	provider := s.findShareSession(user.Username, user.Role, shareName)
	if provider == nil {
		_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: false, Error: "share not found or unauthorized: " + shareName})
		_ = session.Close()
		return
	}

	s.logger.Info("[share] consumer connected", zap.String("share", shareName), zap.String("user", user.Username), zap.String("addr", ip))
	_ = protocol.SendJSON(ctrl, protocol.AckMessage{Type: protocol.MsgTypeAck, OK: true})

	go s.runHeartbeat(session, ctrl, nil)

	// Accept forwarded target streams from consumer and bridge them to provider.
	go func() {
		defer func() { _ = recover() }()
		defer func() { _ = session.Close() }()
		for {
			consumerStream, err := session.AcceptStream()
			if err != nil {
				return
			}
			go func(cs *yamux.Stream) {
				defer func() { _ = recover() }()
				s.bridgeShareStream(cs, user.Username, user.Role, shareName)
			}(consumerStream)
		}
	}()
}

func (s *Server) bridgeShareStream(consumerStream *yamux.Stream, username string, role int16, shareName string) {
	defer func() { _ = consumerStream.Close() }()

	target, err := protocol.ReadDataHeader(consumerStream)
	if err != nil {
		s.logger.Warn("[share] read target header failed", zap.Error(err))
		return
	}

	provider := s.findShareSession(username, role, shareName)
	if provider == nil || provider.Session == nil {
		_ = protocol.WriteDialStatus(consumerStream, false, "share provider offline")
		return
	}

	providerStream, err := provider.Session.OpenStream()
	if err != nil {
		_ = protocol.WriteDialStatus(consumerStream, false, "failed to reach share provider")
		return
	}
	defer func() { _ = providerStream.Close() }()

	if err := protocol.WriteDataHeader(providerStream, target); err != nil {
		_ = protocol.WriteDialStatus(consumerStream, false, "failed to forward target header")
		return
	}

	done := make(chan struct{}, 1)
	go func() {
		defer func() { _ = recover() }()
		_, _ = netutil.CopyBuffer(providerStream, consumerStream)
		_ = providerStream.Close()
		done <- struct{}{}
	}()
	_, _ = netutil.CopyBuffer(consumerStream, providerStream)
	_ = consumerStream.Close()
	<-done
}

func (s *Server) findShareSession(username string, role int16, shareName string) *ShareSession {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if ss, ok := s.shareToSes[shareSessionKey(username, shareName)]; ok {
		return ss
	}
	// Admins (role == 1) may connect to any active share by name.
	if role == 1 {
		for _, ss := range s.shareToSes {
			if ss.Name == shareName {
				return ss
			}
		}
	}
	return nil
}

func (s *Server) updateShareState(ss *ShareSession) {
	if s.tunnelUsecase == nil {
		return
	}
	info := domainTunnel.TunnelInfo{
		Name:         ss.ClientName,
		ClientName:   ss.Username,
		Hosts:        []string{"share://" + ss.Name},
		InspectHosts: []string{},
		ConnectedAt:  ss.Connected,
		LastPing:     time.Now(),
	}
	if err := s.tunnelUsecase.RegisterTunnel(context.Background(), fmt.Sprintf("%p", ss), info); err != nil {
		s.logger.Error("[share] failed to update share state in store", zap.Error(err))
	}
}

func (s *Server) cleanupShare(ss *ShareSession) {
	key := shareSessionKey(ss.Username, ss.Name)
	s.mu.Lock()
	if cur, ok := s.shareToSes[key]; ok && cur == ss {
		delete(s.shareToSes, key)
	}
	s.mu.Unlock()

	if s.tunnelUsecase != nil {
		_ = s.tunnelUsecase.UnregisterTunnel(context.Background(), fmt.Sprintf("%p", ss))
	}
}

func (s *Server) runHeartbeat(session *yamux.Session, ctrl *yamux.Stream, onPong func()) {
	defer func() { _ = recover() }()
	hb := s.heartbeatInterval
	if hb == 0 {
		hb = 15 * time.Second
	}
	ticker := time.NewTicker(hb)
	defer ticker.Stop()
	for {
		select {
		case <-session.CloseChan():
			return
		case <-ticker.C:
			if err := protocol.SendJSON(ctrl, protocol.PingMessage{Type: protocol.MsgTypePing, Ts: protocol.NowMillis()}); err != nil {
				_ = session.Close()
				return
			}
			_ = ctrl.SetReadDeadline(time.Now().Add(20 * time.Second))
			m, err := protocol.ReadJSON(ctrl)
			if err != nil {
				_ = session.Close()
				return
			}
			t, _ := protocol.GetString(m, "type")
			if t != protocol.MsgTypePong {
				_ = session.Close()
				return
			}
			_ = ctrl.SetReadDeadline(time.Time{})
			if onPong != nil {
				onPong()
			}
		}
	}
}
