package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

type Record struct {
	Name  string            `json:"name"`
	Tags  []string          `json:"tags"`
	Attrs map[string]string `json:"attrs"`
}

type Store struct {
	path string
	recs []Record
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{2,31}$`)

func (s *Store) Add(r Record) error {
	if !nameRe.MatchString(r.Name) {
		return fmt.Errorf("bad name %q", r.Name)
	}
	s.recs = append(s.recs, r)
	return nil
}

func (s *Store) Save() error {
	b, err := json.MarshalIndent(s.recs, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, b, 0o644)
}

func main() {
	s := &Store{path: filepath.Join(os.TempDir(), "jsonstore.json")}
	_ = s.Add(Record{"widget_one", []string{"a", "b"}, map[string]string{"k": "v"}})
	_ = s.Add(Record{"Bad Name", nil, nil})
	b, _ := json.Marshal(s.recs)
	fmt.Println(string(b))
}
