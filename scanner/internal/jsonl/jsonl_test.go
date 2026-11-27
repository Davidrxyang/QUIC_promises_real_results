package jsonl

import (
	"os"
	"path/filepath"
	"testing"
)

type rec struct {
	N int `json:"n"`
}

func TestAppendCutsPartialLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.jsonl")
	if err := os.WriteFile(path, []byte("{\"n\":1}\n{\"n\":2}\n{\"n\":"), 0o644); err != nil {
		t.Fatal(err)
	}
	w, err := Append(path)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(rec{3})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := Read[rec](path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].N != 1 || got[1].N != 2 || got[2].N != 3 {
		t.Errorf("after resume: %+v, want 1 2 3", got)
	}
}

func TestAppendNewAndNoNewline(t *testing.T) {
	dir := t.TempDir()
	// A missing file is created.
	w, err := Append(filepath.Join(dir, "new.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	w.Write(rec{1})
	w.Close()
	// A file with only a partial record becomes empty before appending.
	path := filepath.Join(dir, "partial.jsonl")
	os.WriteFile(path, []byte("{\"n\":"), 0o644)
	w, _ = Append(path)
	w.Write(rec{7})
	w.Close()
	got, _ := Read[rec](path)
	if len(got) != 1 || got[0].N != 7 {
		t.Errorf("got %+v, want 7", got)
	}
}
