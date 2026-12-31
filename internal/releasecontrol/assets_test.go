package releasecontrol

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseTitleDefaults(t *testing.T) {
	if defaultReleaseTitle("v1.2.3", "sdk") != "v1.2.3" || defaultReleaseTitle("cmd/app/v1.2.3", "cli") != "v1.2.3 (CLI)" {
		t.Fatal("release title role drift")
	}
}

func TestAssetPolicyStrict(t *testing.T) {
	p := filepath.Join(t.TempDir(), "assets.json")
	valid := `{"schema":1,"assets":[{"name":"app.tar.gz","size":12,"sha256":"` + strings.Repeat("a", 64) + `"}]}`
	for _, raw := range []string{valid, `{"schema":1,"assets":[]}`} {
		write(t, p, raw)
		if v, err := readAssetPolicy(p); err != nil || v == nil {
			t.Fatalf("%+v %v", v, err)
		}
	}
	for _, raw := range []string{`{"schema":1,"assets":null}`, strings.Replace(valid, `"schema":1`, `"schema":1,"schema":1`, 1), strings.Replace(valid, "app.tar.gz", "../app.tar.gz", 1), strings.Replace(valid, `"size":12`, `"size":0`, 1), strings.Replace(valid, `"size":12`, `"SIZE":12`, 1), strings.Replace(valid, `"name":"app.tar.gz"`, `"name":"app.tar.gz","extra":1`, 1)} {
		write(t, p, raw)
		if _, err := readAssetPolicy(p); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
}

func TestReleaseAssetLatestReadback(t *testing.T) {
	const base = "repos/org/app"
	const tag = "v1.2.3"
	const release = `{"id":101,"name":"v1.2.3","tag_name":"v1.2.3","draft":false,"prerelease":false,"body":"notes"}`
	const different = `{"id":202,"name":"v1.2.4","tag_name":"v1.2.4","draft":false,"prerelease":false,"body":"notes"}`
	hash := strings.Repeat("a", 64)
	want := []expectedAsset{{Name: "app.tar.gz", Size: 12, SHA256: hash}}
	for _, tc := range []struct{ mode, assets, latest string }{
		{"ok", "asset_metadata_and_github_digests_match", "matches"},
		{"bad-digest", "asset_digest_conflict", "matches"},
		{"missing-digest", "asset_digest_unavailable", "matches"},
		{"missing", "asset_set_or_metadata_conflict", "matches"},
		{"extra", "asset_set_or_metadata_conflict", "matches"},
		{"latest", "asset_metadata_and_github_digests_match", "conflict"},
		{"changed", "unknown", "unknown"},
		{"api-error", "unknown", "matches"},
		{"missing-id", "unknown", "unknown"},
		{"zero-id", "unknown", "unknown"},
		{"negative-id", "unknown", "unknown"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			reads := 0
			get := func(_ context.Context, endpoint string, dst any) error {
				switch endpoint {
				case base + "/releases/tags/" + tag:
					reads++
					v := release
					if tc.mode == "changed" && reads == 2 {
						v = different
					}
					switch tc.mode {
					case "missing-id":
						v = strings.Replace(v, `"id":101,`, "", 1)
					case "zero-id":
						v = strings.Replace(v, `"id":101`, `"id":0`, 1)
					case "negative-id":
						v = strings.Replace(v, `"id":101`, `"id":-1`, 1)
					}
					return json.Unmarshal([]byte(v), dst)
				case base + "/releases/latest":
					v := release
					if tc.mode == "latest" {
						v = different
					}
					return json.Unmarshal([]byte(v), dst)
				case base + "/releases/101/assets?per_page=100&page=1":
					if tc.mode == "api-error" {
						return errNotFound
					}
					a := remoteAsset{ID: 99, Name: "app.tar.gz", State: "uploaded", Size: 12, Digest: "sha256:" + hash}
					switch tc.mode {
					case "bad-digest":
						a.Digest = "sha256:" + strings.Repeat("b", 64)
					case "missing-digest":
						a.Digest = ""
					}
					l := []remoteAsset{a}
					if tc.mode == "missing" {
						l = []remoteAsset{}
					}
					if tc.mode == "extra" {
						l = append(l, remoteAsset{ID: 100, Name: "extra"})
					}
					*dst.(*[]remoteAsset) = l
					return nil
				default:
					t.Fatalf("unexpected GET: %s", endpoint)
					return nil
				}
			}
			m, a, l := releaseReadback(context.Background(), get, "org/app", tag, tag, tag, "", want, "true")
			if a != tc.assets || l != tc.latest || ((tc.mode == "changed" || strings.HasSuffix(tc.mode, "-id")) && m != "unknown") {
				t.Fatalf("metadata=%s assets=%s latest=%s", m, a, l)
			}
			if strings.HasSuffix(tc.mode, "-id") && reads != 1 {
				t.Fatalf("unidentified release queried beyond initial response")
			}
		})
	}
}

func TestAuthenticatedRefsIdentityAndPeel(t *testing.T) {
	object, commit := strings.Repeat("a", 40), strings.Repeat("b", 40)
	const tag = "cmd/app/v1.2.3"
	for _, tc := range []string{"ok", "absent", "wrong-repo", "wrong-tag", "lightweight", "changed", "api-error"} {
		t.Run(tc, func(t *testing.T) {
			reads := 0
			get := func(_ context.Context, endpoint string, dst any) error {
				switch endpoint {
				case "repos/org/app":
					raw := `{"id":1,"full_name":"org/app"}`
					if tc == "wrong-repo" {
						raw = `{"id":2,"full_name":"other/app"}`
					}
					return json.Unmarshal([]byte(raw), dst)
				case "repos/org/app/git/matching-refs/tags/" + tag:
					reads++
					if tc == "api-error" {
						return errNotFound
					}
					v := []gitRef{{Ref: "refs/tags/" + tag, Object: gitObject{Type: "tag", SHA: object}}}
					if tc == "lightweight" {
						v[0].Object = gitObject{Type: "commit", SHA: commit}
					}
					if tc == "absent" || (tc == "changed" && reads == 2) {
						v = []gitRef{}
					}
					*dst.(*[]gitRef) = v
					return nil
				case "repos/org/app/git/tags/" + object:
					v := gitTag{SHA: object, Tag: tag, Object: gitObject{Type: "commit", SHA: commit}}
					if tc == "wrong-tag" {
						v.Tag = "other"
					}
					*dst.(*gitTag) = v
					return nil
				default:
					t.Fatalf("unexpected GET: %s", endpoint)
					return nil
				}
			}
			got, err := authenticatedRefs(context.Background(), get, "org/app", []string{tag})
			switch tc {
			case "ok":
				if err != nil || got[tag] != (observation{"present", object, commit}) {
					t.Fatalf("%+v %v", got, err)
				}
			case "absent":
				if err != nil || got[tag].state != "absent" {
					t.Fatalf("%+v %v", got, err)
				}
			case "lightweight":
				if err != nil || got[tag].state != "unpeeled" {
					t.Fatalf("%+v %v", got, err)
				}
			default:
				if err == nil {
					t.Fatalf("accepted %+v", got)
				}
			}
		})
	}
}
