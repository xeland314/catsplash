package server

import (
	"log"
	"net/http"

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

	// Already authenticated: do not re-create firewall rules (that would
	// reset the byte counters). Over-quota clients are refused.
	existing, err := s.db.GetClient(mac)
	if err != nil {
		log.Printf("Auth failed: DB lookup error for %s: %v", maskMAC(mac), err)
		s.renderError(w, "Error al registrar dispositivo.")
		return
	}
	if existing != nil {
		if existing.State == state.StateAuthenticated {
			if existing.IP == ip {
				s.renderSuccess(w)
				return
			}
			// IP changed (e.g. DHCP renewal): drop the stale rules and
			// re-create them for the new IP below.
			if err := s.fw.BlockClient(mac, existing.IP); err != nil {
				log.Printf("Auth: failed to remove stale rules for %s (%s): %v", maskMAC(mac), maskIP(existing.IP), err)
			}
		}
		if overQuota(existing) {
			log.Printf("Auth refused: %s exceeded data quota", maskMAC(mac))
			s.renderError(w, "Has alcanzado tu límite de datos.")
			return
		}
	}

	// Update DB and Firewall
	if err := s.db.UpsertClient(mac, ip, consent); err != nil {
		log.Printf("Auth failed: DB upsert error for %s: %v", maskMAC(mac), err)
		s.renderError(w, "Error al registrar dispositivo.")
		return
	}

	if err := s.db.Authenticate(mac, ip); err != nil {
		log.Printf("Auth failed: DB authenticate error for %s: %v", maskMAC(mac), err)
		s.renderError(w, "Error al autenticar sesión.")
		return
	}

	if err := s.fw.AllowClient(mac, ip); err != nil {
		log.Printf("Auth failed: Firewall allow error for %s: %v", maskMAC(mac), err)
		s.renderError(w, "Error al configurar el firewall.")
		return
	}

	// Store session token for ARCO+ data access
	if err := s.db.SetSessionToken(mac, cookie.Value); err != nil {
		log.Printf("Auth failed: SetSessionToken error for %s: %v", maskMAC(mac), err)
	}

	log.Printf("Auth success for %s", maskMAC(mac))

	// Audit trail — LOPDP traceability
	if logErr := s.db.LogAuditEvent(state.AuditAuthSuccess, maskMAC(mac), ip, "session_started"); logErr != nil {
		log.Printf("Failed to log audit event: %v", logErr)
	}

	s.renderSuccess(w)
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
