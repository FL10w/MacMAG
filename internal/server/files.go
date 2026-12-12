package server

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/FL10w/MacMAG/internal/storage"
)

func (s *Server) fileUser(w http.ResponseWriter, r *http.Request) (int64, bool) {
	userID, err := s.UserIDFromAuthorization(r.Context(), r.Header.Get("Authorization"))
	if errors.Is(err, ErrUnauthorized) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return 0, false
	}
	if err != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return 0, false
	}
	w.Header().Set("Cache-Control", "no-store")
	return userID, true
}

func (s *Server) listFiles(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.fileUser(w, r)
	if !ok {
		return
	}
	files, err := s.files.List(userID)
	if err != nil {
		writeFileError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(files)
}

func (s *Server) uploadFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.fileUser(w, r)
	if !ok {
		return
	}
	body := uploadReader{body: r.Body, response: http.NewResponseController(w)}
	if err := s.files.Save(userID, r.PathValue("name"), body); err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			http.Error(w, "upload timed out", http.StatusRequestTimeout)
			return
		}
		writeFileError(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

type uploadReader struct {
	body     io.Reader
	response *http.ResponseController
}

func (r uploadReader) Read(p []byte) (int, error) {
	err := r.response.SetReadDeadline(time.Now().Add(15 * time.Second))
	if err != nil && !errors.Is(err, http.ErrNotSupported) {
		return 0, err
	}
	return r.body.Read(p)
}

func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.fileUser(w, r)
	if !ok {
		return
	}
	file, err := s.files.Open(userID, r.PathValue("name"))
	if err != nil {
		writeFileError(w, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeFileError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	if _, err := io.Copy(w, file); err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) deleteFile(w http.ResponseWriter, r *http.Request) {
	userID, ok := s.fileUser(w, r)
	if !ok {
		return
	}
	if err := s.files.Delete(userID, r.PathValue("name")); err != nil {
		writeFileError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeFileError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrInvalidFileName):
		http.Error(w, "invalid file name", http.StatusBadRequest)
	case errors.Is(err, storage.ErrFileExists):
		http.Error(w, "file already exists", http.StatusConflict)
	case errors.Is(err, fs.ErrNotExist):
		http.Error(w, "file not found", http.StatusNotFound)
	default:
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
