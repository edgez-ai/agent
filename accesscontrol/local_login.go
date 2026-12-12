package accesscontrol

import (
	"context"
	"net/http"
	"time"
)

type localLogin struct {
	secretHash string
	actor      string
	expires    time.Time
}

type localSession struct {
	actor   string
	expires time.Time
}

func (e *Engine) localLoginStart(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for code, login := range e.localLogins {
		if !now.Before(login.expires) {
			delete(e.localLogins, code)
		}
	}
	if len(e.localLogins) >= 8 {
		http.Error(w, "too many local sign-in requests", http.StatusTooManyRequests)
		return
	}
	code, secret := randomSecret(), randomSecret()
	e.localLogins[code] = localLogin{secretHash: secretHash(secret), expires: now.Add(5 * time.Minute)}
	jsonReply(w, map[string]string{"code": code, "secret": secret})
}

func (e *Engine) localLoginFinish(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Code   string `json:"code"`
		Secret string `json:"secret"`
	}
	if !decodeSmall(w, r, &request) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	login, ok := e.localLogins[request.Code]
	if !ok || !now.Before(login.expires) || !matchesSecret(request.Secret, login.secretHash) {
		http.Error(w, "local sign-in request expired", http.StatusGone)
		return
	}
	if login.actor == "" {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	for hash, session := range e.localSessions {
		if !now.Before(session.expires) {
			delete(e.localSessions, hash)
		}
	}
	if len(e.localSessions) >= 16 {
		http.Error(w, "too many local sessions", http.StatusTooManyRequests)
		return
	}
	if err := e.recordLocked(Audit{Actor: login.actor, Action: "local.login", Target: "local-ui", Decision: "allow"}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	delete(e.localLogins, request.Code)
	token := randomSecret()
	e.localSessions[secretHash(token)] = localSession{actor: login.actor, expires: now.Add(time.Hour)}
	jsonReply(w, map[string]string{"token": token})
}

func (e *Engine) approveLocalLogin(w http.ResponseWriter, code, administrator, principal, otp string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.policy.canManageSettings(principal) {
		http.Error(w, "remote management denied by local policy", http.StatusForbidden)
		return
	}
	login, ok := e.localLogins[code]
	if !ok || !time.Now().Before(login.expires) || login.actor != "" {
		http.Error(w, "local sign-in code is invalid or expired", http.StatusBadRequest)
		return
	}
	login.actor = "appwrite:" + administrator
	if !e.consumeDeviceOTPLocked(w, otp, login.actor) {
		return
	}
	if err := e.recordLocked(Audit{Actor: login.actor, Action: "local.login.approve", Target: "local-ui", Decision: "allow"}); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	e.localLogins[code] = login
	jsonReply(w, map[string]bool{"approved": true})
}

func (e *Engine) localSessionContext(ctx context.Context, token string) (context.Context, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	session, ok := e.localSessions[secretHash(token)]
	if !ok || !time.Now().Before(session.expires) {
		return ctx, false
	}
	return context.WithValue(ctx, adminActorKey{}, session.actor), true
}
