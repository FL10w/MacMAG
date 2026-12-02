package server

import (
	"net/http"

	"github.com/FL10w/MacMAG/internal/storage"
)

type Server struct {
	store *storage.Store
	mux   *http.ServeMux
}

func New(store *storage.Store) *Server {
	s := &Server{store: store, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /auth/register", s.register)
	s.mux.HandleFunc("POST /auth/login", s.login)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}
