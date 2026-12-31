package evidence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/fastabc/fastrelease/internal/githubapi"
)

// Run is offline unless --github explicitly asks for read-only GitHub metadata.
// It never executes consumer-controlled workflow code.
func Run(args []string, out io.Writer) error {
	collect := len(args) > 0 && args[0] == "collect"
	if collect {
		args = args[1:]
	}
	fs := flag.NewFlagSet("ci-evidence", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pf := fs.String("policy", "", "trusted policy JSON")
	bf := fs.String("evidence", "", "normalized CI observations JSON")
	live := fs.Bool("github", false, "cross-check pinned GitHub run/job/step metadata (GET only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pf == "" || (!collect && *bf == "") || len(fs.Args()) > 0 {
		return errors.New("usage: ci-evidence --policy FILE --evidence FILE [--github]")
	}
	var p Policy
	var b Bundle
	if err := readJSON(*pf, &p); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if collect {
		if !*live || *bf != "" {
			return errors.New("usage: ci-evidence collect --policy FILE --github")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		bundle, err := collectGitHub(ctx, p, githubapi.Get)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(bundle)
	}
	if err := readJSON(*bf, &b); err != nil {
		return fmt.Errorf("evidence: %w", err)
	}
	var r Report
	var err error
	if *live {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		r, err = checkGitHub(ctx, p, b, githubapi.Get)
	} else {
		r, err = Verify(p, b)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(r)
}

const maxInput = 4 << 20

func readJSON(name string, dst any) error {
	st, err := os.Stat(name)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() > maxInput {
		return errors.New("expected regular JSON file <= 4 MiB")
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxInput+1))
	if err != nil {
		return err
	}
	if len(b) > maxInput {
		return errors.New("JSON exceeds 4 MiB")
	}
	return decodeJSON(b, dst)
}
func decodeJSON(b []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := walk(d, 0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	return d.Decode(dst)
}

// The schema has no free-form object keys. Reject duplicates and folded-key
// aliases before encoding/json can silently accept the last value.
func walk(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting exceeds limit")
	}
	tok, err := d.Token()
	if err != nil {
		return err
	}
	del, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if del == '{' {
		seen := map[string]bool{}
		for d.More() {
			t, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := t.(string)
			if !ok || s == "" || strings.Trim(s, "abcdefghijklmnopqrstuvwxyz_0123456789") != "" || seen[s] {
				return fmt.Errorf("invalid or repeated JSON field %q", s)
			}
			seen[s] = true
			if e = walk(d, depth+1); e != nil {
				return e
			}
		}
	} else if del == '[' {
		for d.More() {
			if e := walk(d, depth+1); e != nil {
				return e
			}
		}
	} else {
		return errors.New("unexpected JSON delimiter")
	}
	_, err = d.Token()
	return err
}
