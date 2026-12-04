package server

import (
	"net/http"
	"path/filepath"

	"github.com/FL10w/MacMAG/internal/storage"
)

type Server struct {
	store *storage.Store
	files *storage.FileStore
	mux   *http.ServeMux
}

func New(store *storage.Store) *Server {
	return NewWithFileRoot(store, filepath.Join("files", "server"))
}

func NewWithFileRoot(store *storage.Store, root string) *Server {
	s := &Server{store: store, files: storage.NewFileStore(root), mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /auth/register", s.register)
	s.mux.HandleFunc("POST /auth/login", s.login)
	s.mux.HandleFunc("GET /files", s.listFiles)
	s.mux.HandleFunc("POST /files/{name}", s.uploadFile)
	s.mux.HandleFunc("GET /files/{name}", s.downloadFile)
	s.mux.HandleFunc("DELETE /files/{name}", s.deleteFile)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}
