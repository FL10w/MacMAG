package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

var ErrLoginTaken = errors.New("login already taken")

type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY,
	login TEXT NOT NULL UNIQUE,
	password_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token_hash BLOB PRIMARY KEY NOT NULL,
	user_id INTEGER NOT NULL REFERENCES users(id)
);`

func Open(dbPath string) (*Store, error) {
	absolutePath, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, fmt.Errorf("resolve database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absolutePath), 0700); err != nil {
		return nil, fmt.Errorf("create database directory: %w", err)
	}

	path := filepath.ToSlash(absolutePath)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	dsn := url.URL{
		Scheme: "file",
		Path:   path,
		RawQuery: url.Values{
			"_pragma": {"busy_timeout(5000)", "foreign_keys(1)"},
		}.Encode(),
	}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := initializeSchema(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize SQLite: %w", err)
	}
	return &Store{db: db}, nil
}

func initializeSchema(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schema); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) CreateUser(ctx context.Context, login string, passwordHash []byte) error {
	result, err := s.db.ExecContext(ctx, `
INSERT INTO users (login, password_hash) VALUES (?, ?)
ON CONFLICT(login) DO NOTHING`, login, passwordHash)
	if err != nil {
		return err
	}
	inserted, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if inserted == 0 {
		return ErrLoginTaken
	}
	return nil
}

func (s *Store) UserByLogin(ctx context.Context, login string) (int64, []byte, error) {
	var id int64
	var passwordHash []byte
	err := s.db.QueryRowContext(ctx, `SELECT id, password_hash FROM users WHERE login = ?`, login).
		Scan(&id, &passwordHash)
	return id, passwordHash, err
}

func (s *Store) CreateSession(ctx context.Context, userID int64, tokenHash [32]byte) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (token_hash, user_id) VALUES (?, ?)`, tokenHash[:], userID)
	return err
}

func (s *Store) UserIDByTokenHash(ctx context.Context, tokenHash [32]byte) (int64, error) {
	var userID int64
	err := s.db.QueryRowContext(ctx, `SELECT user_id FROM sessions WHERE token_hash = ?`, tokenHash[:]).Scan(&userID)
	return userID, err
}
