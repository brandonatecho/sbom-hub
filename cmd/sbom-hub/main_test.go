package main

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseArgsAcceptsFlagsBeforeAndAfterPositionals(t *testing.T) {
	cases := [][]string{
		{"--type", "dotnet", "-o", "out.json", "./app"},
		{"./app", "--type", "dotnet", "-o", "out.json"},
		{"--type", "dotnet", "./app", "-o", "out.json"},
	}
	for _, args := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		typ := fs.String("type", "auto", "")
		out := fs.String("o", "", "")
		pos, err := parseArgs(fs, args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if *typ != "dotnet" || *out != "out.json" || !reflect.DeepEqual(pos, []string{"./app"}) {
			t.Errorf("%v => type=%q out=%q pos=%v", args, *typ, *out, pos)
		}
	}
}

func TestParseArgsBoolFlagAfterPositional(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	pe := fs.Bool("prefer-echo", false, "")
	pos, err := parseArgs(fs, []string{"./app", "--prefer-echo"})
	if err != nil || !*pe || len(pos) != 1 {
		t.Fatalf("pe=%v pos=%v err=%v", *pe, pos, err)
	}
}

// The exact form the README documents: file first, flags after.
func TestConvertDocumentedFlagOrder(t *testing.T) {
	out := filepath.Join(t.TempDir(), "bom.json")
	in, _ := filepath.Abs("../../testdata/github-spdx.json")
	if err := cmdConvert([]string{in, "-o", out}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(b), `"bomFormat":"CycloneDX"`) {
		t.Fatalf("%s %v", b, err)
	}
}

func TestGenerateRequiresExactlyOnePath(t *testing.T) {
	if err := cmdGenerate([]string{}); err == nil {
		t.Fatal("no path must be an error")
	}
	if err := cmdGenerate([]string{"a", "b"}); err == nil {
		t.Fatal("two paths must be an error")
	}
}
