package manager

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"time"
)

const launchGrantTTL = time.Minute

type launchGrant struct {
	AppID     string
	ExpiresAt time.Time
}

func (s *Service) issueLaunchGrant(appID string) (string, time.Time, error) {
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		return "", time.Time{}, err
	}
	token := hex.EncodeToString(value)
	expiresAt := s.now().UTC().Add(launchGrantTTL)
	s.launchMu.Lock()
	defer s.launchMu.Unlock()
	if s.launchGrants == nil {
		s.launchGrants = make(map[string]launchGrant)
	}
	for key, grant := range s.launchGrants {
		if !s.now().Before(grant.ExpiresAt) {
			delete(s.launchGrants, key)
		}
	}
	s.launchGrants[token] = launchGrant{AppID: appID, ExpiresAt: expiresAt}
	return token, expiresAt, nil
}

func (s *Service) validLaunchGrant(appID, token string) bool {
	if token == "" {
		return false
	}
	s.launchMu.Lock()
	defer s.launchMu.Unlock()
	grant, exists := s.launchGrants[token]
	if !exists || !s.now().Before(grant.ExpiresAt) {
		if exists {
			delete(s.launchGrants, token)
		}
		return false
	}
	return subtle.ConstantTimeCompare([]byte(grant.AppID), []byte(appID)) == 1
}

func (s *Service) revokeLaunchGrants(appID string) {
	s.launchMu.Lock()
	defer s.launchMu.Unlock()
	for token, grant := range s.launchGrants {
		if grant.AppID == appID {
			delete(s.launchGrants, token)
		}
	}
}
