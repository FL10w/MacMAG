package storage

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalidFileName = errors.New("invalid file name")
	ErrFileExists      = errors.New("file already exists")
)

type FileInfo struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type FileStore struct {
	root string
}

func NewFileStore(root string) *FileStore {
	return &FileStore{root: root}
}

func (s *FileStore) userDir(userID int64) string {
	return filepath.Join(s.root, strconv.FormatInt(userID, 10))
}

func (s *FileStore) List(userID int64) ([]FileInfo, error) {
	files := []FileInfo{}
	dir := s.userDir(userID)
	if err := checkFileDirectory(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return files, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() || !validFileName(entry.Name()) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if info.Mode().IsRegular() {
			files = append(files, FileInfo{Path: "/" + entry.Name(), Size: info.Size()})
		}
	}
	return files, nil
}

func (s *FileStore) Save(userID int64, name string, src io.Reader) error {
	if !validFileName(name) {
		return ErrInvalidFileName
	}
	dir := s.userDir(userID)
	if err := makeFileDirectory(dir); err != nil {
		return err
	}
	dest := filepath.Join(dir, name)
	if _, err := os.Lstat(dest); err == nil {
		return ErrFileExists
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fileNameError(err)
	}

	staging := filepath.Join(s.root, ".uploads")
	if err := makeFileDirectory(staging); err != nil {
		return err
	}
	temp, err := os.CreateTemp(staging, "upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	_, copyErr := io.Copy(temp, src)
	closeErr := temp.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	err = os.Link(temp.Name(), dest)
	if errors.Is(err, fs.ErrExist) {
		return ErrFileExists
	}
	return fileNameError(err)
}

func (s *FileStore) Open(userID int64, name string) (*os.File, error) {
	path, err := s.regularFilePath(userID, name)
	if err != nil {
		return nil, err
	}
	return os.Open(path)
}

func (s *FileStore) Delete(userID int64, name string) error {
	path, err := s.regularFilePath(userID, name)
	if err != nil {
		return err
	}
	return os.Remove(path)
}

func (s *FileStore) regularFilePath(userID int64, name string) (string, error) {
	if !validFileName(name) {
		return "", ErrInvalidFileName
	}
	dir := s.userDir(userID)
	if err := checkFileDirectory(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return "", fileNameError(err)
	}
	if !info.Mode().IsRegular() {
		return "", fs.ErrNotExist
	}
	return path, nil
}

func fileNameError(err error) error {
	const (
		windowsInvalidName          = syscall.Errno(123)
		windowsFilenameExceedsRange = syscall.Errno(206)
	)
	if errors.Is(err, syscall.ENAMETOOLONG) ||
		(runtime.GOOS == "windows" && (errors.Is(err, windowsInvalidName) || errors.Is(err, windowsFilenameExceedsRange))) {
		return ErrInvalidFileName
	}
	return err
}

func makeFileDirectory(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	return checkFileDirectory(path)
}

func checkFileDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return &os.PathError{Op: "open directory", Path: path, Err: fs.ErrInvalid}
	}
	return nil
}

func validFileName(name string) bool {
	if !utf8.ValidString(name) || !filepath.IsLocal(name) ||
		strings.HasSuffix(name, " ") || strings.HasSuffix(name, ".") {
		return false
	}
	if strings.ContainsAny(name, `/\<>:"|?*`) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
