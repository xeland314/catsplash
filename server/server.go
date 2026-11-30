package server

import (
	"embed"
	"fmt"
	"html/template"
	"net/http"
	"time"

	"github.com/xeland314/catsplash/config"
	"github.com/xeland314/catsplash/firewall"
	"github.com/xeland314/catsplash/state"
)

//go:embed templates/*.html
var templateFS embed.FS

type Server struct {
	cfg       *config.Config
	db        *state.DB
	fw        *firewall.Firewall
	templates *template.Template
	adminTmpl *template.Template
	rl        *RateLimiter
}

func New(cfg *config.Config, db *state.DB, fw *firewall.Firewall) *Server {
	tmpl := template.Must(template.ParseFS(templateFS, "templates/portal.html", "templates/success.html", "templates/error.html", "templates/privacy.html"))

	adminFuncMap := template.FuncMap{
		"formatTime": func(ts int64) string {
			if ts == 0 {
				return "—"
			}
			return time.Unix(ts, 0).Format("2006-01-02 15:04:05")
		},
	}
	adminTmpl := template.Must(template.New("admin.html").Funcs(adminFuncMap).ParseFS(templateFS, "templates/admin.html"))
	return &Server{
		cfg:       cfg,
		db:        db,
		fw:        fw,
		templates: tmpl,
		adminTmpl: adminTmpl,
		rl:        NewRateLimiter(5, 60*time.Second),
	}
}

func (s *Server) Start() error {
	mux := http.NewServeMux()

	// Handlers
	mux.HandleFunc("/admin", s.basicAuth(s.handleAdmin))
	mux.HandleFunc("/portal", s.handlePortal)
	mux.Handle("/auth", s.rl.Middleware(http.HandlerFunc(s.handleAuth)))
	mux.HandleFunc("/privacy", s.handlePrivacy)
	mux.Handle("/data-request", s.rl.Middleware(http.HandlerFunc(s.handleDataRequest)))
	mux.Handle("/data-deletion", s.rl.Middleware(http.HandlerFunc(s.handleDataDeletion)))
	mux.HandleFunc("/", s.handleRedirect) // Catch-all for intercepcion

	srv := &http.Server{
		Addr:              fmt.Sprintf(":%d", s.cfg.PortalPort),
		Handler:           s.logMiddleware(mux),
		ReadHeaderTimeout: 10 * time.Second, // slowloris hardening for WiFi clients
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	return srv.ListenAndServe()
}
