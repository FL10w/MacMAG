package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/FL10w/MacMAG/internal/server"
	"github.com/FL10w/MacMAG/internal/storage"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "HTTP listen address")
	dbPath := flag.String("db", "data/macmag.db", "SQLite database path")
	flag.Parse()
	if err := run(*addr, *dbPath); err != nil {
		log.Fatal(err)
	}
}

func run(addr, dbPath string) error {
	store, err := storage.Open(dbPath)
	if err != nil {
		return err
	}
	defer store.Close()

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	httpServer := &http.Server{
		Handler:           server.New(store),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("MacMAG listening on http://%s", listener.Addr())
	return httpServer.Serve(listener)
}
