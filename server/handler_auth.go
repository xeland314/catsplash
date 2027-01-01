package server

import (
	"errors"
	"log"
	"net/http"

	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/state"
)

func (s *Server) handleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/portal", http.StatusFound)
		return
	}

	// Validate Nonce
	cookie, err := r.Cookie("catsplash_nonce")
	formNonce := r.FormValue("nonce")

	if err != nil {
		// #nosec G706
		log.Printf("Auth failed: missing cookie 'catsplash_nonce' for IP %s", maskIP(getIPFromRemoteAddr(r.RemoteAddr))) // lopdp:ignore
		if logErr := s.db.LogAuditEvent(state.AuditAuthDenied, "unknown", getIPFromRemoteAddr(r.RemoteAddr), "missing_cookie"); logErr != nil {
			log.Printf("Failed to log audit event: %v", logErr)
		}
		s.renderError(w, "Sesión inválida (falta cookie). Por favor, habilita las cookies e intenta de nuevo.")
		return
	}

	if cookie.Value != formNonce {
		// #nosec G706
		log.Printf("Auth failed: nonce mismatch for IP %s", maskIP(getIPFromRemoteAddr(r.RemoteAddr))) // lopdp:ignore
		if logErr := s.db.LogAuditEvent(state.AuditAuthDenied, "unknown", getIPFromRemoteAddr(r.RemoteAddr), "nonce_mismatch"); logErr != nil {
			log.Printf("Failed to log audit event: %v", logErr)
		}
		s.renderError(w, "Sesión inválida (mismatch). Por favor, recarga la página e intenta de nuevo.")
		return
	}

	// Validate consent
	consent := r.FormValue("consent") == "true"
	if !consent {
		// #nosec G706
		log.Printf("Auth failed: no consent for IP %s", maskIP(getIPFromRemoteAddr(r.RemoteAddr))) // lopdp:ignore
		if logErr := s.db.LogAuditEvent(state.AuditAuthDenied, "unknown", getIPFromRemoteAddr(r.RemoteAddr), "no_consent"); logErr != nil {
			log.Printf("Failed to log audit event: %v", logErr)
		}
		s.renderError(w, "Debes aceptar la política de privacidad para conectarte.")
		return
	}

	ip := getIPFromRemoteAddr(r.RemoteAddr)
	mac, err := getMACFromIP(ip)
	if err != nil {
		// #nosec G706
		log.Printf("Auth failed: could not resolve MAC for IP %s", maskIP(ip)) // lopdp:ignore
		s.renderError(w, "No se pudo identificar tu dispositivo.")
		return
	}

	if msg := s.authorize(mac, ip, cookie.Value); msg != "" {
		s.renderError(w, msg)
		return
	}
	s.renderSuccess(w)
}

// authorize starts the session of a client that has given its consent. It returns
// the message to show if it fails. Nothing is written to the client while holding
// the lock, so a slow connection cannot block the others.
func (s *Server) authorize(mac, ip, token string) string {
	s.db.SessionMu.Lock()
	defer s.db.SessionMu.Unlock()

	// Already authenticated: do not re-create working firewall rules (that
	// would reset the byte counters). Over-quota clients are refused.
	existing, err := s.db.GetClient(mac)
	if err != nil {
		log.Printf("Auth failed: DB lookup error for %s: %v", maskMAC(mac), err)
		return "Error al registrar dispositivo."
	}
	if existing != nil {
		if existing.State == state.StateAuthenticated {
			if existing.IP == ip {
				hasAccess, err := s.fw.HasAccess(mac, ip)
				if err != nil {
					log.Printf("Auth failed: could not check the rules of %s: %v", maskMAC(mac), err)
					return "Error al configurar el firewall."
				}
				if hasAccess {
					return ""
				}
				log.Printf("Auth: restoring the missing rules of %s", maskMAC(mac))
			}
			// IP changed (e.g. DHCP renewal) or its rules are missing: drop
			// what is left and re-create them for the current IP below.
			if err := s.fw.BlockClient(mac, existing.IP); err != nil {
				log.Printf("Auth failed: could not remove stale rules for %s (%s): %v", maskMAC(mac), maskIP(existing.IP), err)
				return "Error al configurar el firewall."
			}
		}
		if overQuota(existing) {
			log.Printf("Auth refused: %s exceeded data quota", maskMAC(mac))
			return "Has alcanzado tu límite de datos."
		}
	}

	// Update DB and Firewall
	if err := s.db.UpsertClient(mac, ip, true); err != nil {
		log.Printf("Auth failed: DB upsert error for %s: %v", maskMAC(mac), err)
		return "Error al registrar dispositivo."
	}

	if err := s.db.Authenticate(mac, ip); err != nil {
		log.Printf("Auth failed: DB authenticate error for %s: %v", maskMAC(mac), err)
		return "Error al autenticar sesión."
	}

	if err := s.fw.AllowClient(mac, ip); errors.Is(err, firewall.ErrQoS) {
		log.Printf("Warning: %s has access without bandwidth limits: %v", maskMAC(mac), err)
	} else if err != nil {
		log.Printf("Auth failed: Firewall allow error for %s: %v", maskMAC(mac), err)
		// Do not leave it authenticated without access. If a rule may remain, keep
		// the session so that it can still expire or be kicked.
		if err := s.fw.BlockClient(mac, ip); err != nil {
			log.Printf("Auth: could not undo the rules of %s: %v", maskMAC(mac), err)
		} else if err := s.db.Deauthenticate(mac); err != nil {
			log.Printf("Auth: could not undo the session of %s: %v", maskMAC(mac), err)
		}
		return "Error al configurar el firewall."
	}

	// Store session token for ARCO+ data access
	if err := s.db.SetSessionToken(mac, token); err != nil {
		log.Printf("Auth failed: SetSessionToken error for %s: %v", maskMAC(mac), err)
	}

	log.Printf("Auth success for %s", maskMAC(mac))

	// Audit trail — LOPDP traceability
	if logErr := s.db.LogAuditEvent(state.AuditAuthSuccess, maskMAC(mac), ip, "session_started"); logErr != nil {
		log.Printf("Failed to log audit event: %v", logErr)
	}

	return ""
}

// overQuota reports whether a client has consumed its data allowance.
func overQuota(c *state.Client) bool {
	return c.MaxBytes > 0 && c.BytesIn+c.BytesOut >= c.MaxBytes
}

func (s *Server) renderSuccess(w http.ResponseWriter) {
	data := struct {
		RedirectURL string
	}{
		RedirectURL: "http://www.google.com", // Default redirect
	}
	if tplErr := s.templates.ExecuteTemplate(w, "success.html", data); tplErr != nil {
		log.Printf("Failed to render success template: %v", tplErr)
	}
}

func (s *Server) renderError(w http.ResponseWriter, msg string) {
	w.WriteHeader(http.StatusBadRequest)
	data := struct {
		Message string
	}{
		Message: msg,
	}
	if err := s.templates.ExecuteTemplate(w, "error.html", data); err != nil {
		log.Printf("Failed to render error template: %v", err)
	}
}
