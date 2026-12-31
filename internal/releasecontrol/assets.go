package releasecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
)

type expectedAsset struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}
type assetPolicy struct {
	Schema int             `json:"schema"`
	Assets []expectedAsset `json:"assets"`
}
type remoteAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}

var assetNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$`)
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func readAssetPolicy(name string) ([]expectedAsset, error) {
	raw, err := smallFile(name, 1<<20)
	if err != nil {
		return nil, err
	}
	// Strictly check keys at every object before decoding. This avoids duplicate
	// keys or case-folded aliases silently changing reviewed asset expectations.
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := checkAssetKeys(d, 0); err != nil {
		return nil, err
	}
	var p assetPolicy
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF || p.Schema != 1 || len(p.Assets) > 1000 {
		return nil, errors.New("invalid reviewed release asset policy")
	}
	seen := map[string]bool{}
	for _, a := range p.Assets {
		if !assetNameRE.MatchString(a.Name) || seen[a.Name] || !digestRE.MatchString(a.SHA256) || a.Size <= 0 {
			return nil, errors.New("invalid or duplicate expected release asset")
		}
		seen[a.Name] = true
	}
	if p.Assets == nil {
		return nil, errors.New("explicit assets array required (empty array permits asset-free SDK)")
	}
	slices.SortFunc(p.Assets, func(a, b expectedAsset) int {
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	return p.Assets, nil
}

func checkAssetKeys(d *json.Decoder, depth int) error {
	if depth > 4 {
		return errors.New("asset policy nesting exceeds schema")
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			key, ok := k.(string)
			if e != nil || !ok || seen[key] || (key != "schema" && key != "assets" && key != "name" && key != "sha256" && key != "size") {
				return errors.New("invalid or repeated asset policy key")
			}
			seen[key] = true
			if err := checkAssetKeys(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	case json.Delim('['):
		for d.More() {
			if err := checkAssetKeys(d, depth+1); err != nil {
				return err
			}
		}
		_, err = d.Token()
	}
	return err
}

func assetStatus(ctx context.Context, get githubGet, base string, releaseID int64, expected []expectedAsset) string {
	want := map[string]expectedAsset{}
	for _, a := range expected {
		want[a.Name] = a
	}
	seen := map[string]bool{}
	ids := map[int64]bool{}
	missingDigest := false
	for pg := 1; pg <= 11; pg++ {
		var observed []remoteAsset
		if err := get(ctx, fmt.Sprintf("%s/releases/%d/assets?per_page=100&page=%d", base, releaseID, pg), &observed); err != nil || observed == nil || len(observed) > 100 {
			return "unknown"
		}
		for _, a := range observed {
			exp, ok := want[a.Name]
			if !ok || seen[a.Name] || a.ID <= 0 || ids[a.ID] || a.Size != exp.Size || a.State != "uploaded" {
				return "asset_set_or_metadata_conflict"
			}
			seen[a.Name], ids[a.ID] = true, true
			if a.Digest == "" {
				missingDigest = true
			} else if a.Digest != "sha256:"+exp.SHA256 {
				return "asset_digest_conflict"
			}
		}
		if len(observed) < 100 {
			if len(seen) != len(want) {
				return "asset_set_or_metadata_conflict"
			}
			if missingDigest {
				return "asset_digest_unavailable"
			}
			return "asset_metadata_and_github_digests_match"
		}
	}
	return "unknown"
}

func releaseReadback(ctx context.Context, get githubGet, slug, tag, title, version, noteDigest string, expected []expectedAsset, latest string) (metadata, assets, latestState string) {
	metadata, assets, latestState = "unknown", "not_requested", "not_requested"
	if expected != nil {
		assets = "unknown"
	}
	if latest != "" {
		latestState = "unknown"
	}
	base := "repos/" + slug
	endpoint := base + "/releases/tags/" + url.PathEscape(tag)
	var info releaseInfo
	if err := get(ctx, endpoint, &info); err != nil {
		if errors.Is(err, errNotFound) {
			metadata = "no_public_release_visible"
		}
		return
	}
	metadata = metadataStatus(info, tag, title, version, noteDigest)
	if (expected == nil && latest == "") || (metadata != "metadata_and_notes_match" && metadata != "metadata_matches_notes_not_verified") || info.ID == nil || *info.ID <= 0 {
		return
	}
	if expected != nil {
		assets = assetStatus(ctx, get, base, *info.ID, expected)
	}
	if latest != "" {
		var l releaseInfo
		if err := get(ctx, base+"/releases/latest", &l); err == nil && l.ID != nil && *l.ID > 0 && l.Tag != nil && l.Draft != nil && !*l.Draft && l.Prerelease != nil && !*l.Prerelease {
			isLatest := *l.ID == *info.ID && *l.Tag == tag
			if (*l.ID == *info.ID) != (*l.Tag == tag) {
				latestState = "metadata_conflict"
			} else if (latest == "true") == isLatest {
				latestState = "matches"
			} else {
				latestState = "conflict"
			}
		}
	}
	var after releaseInfo
	if err := get(ctx, endpoint, &after); err != nil || !sameRelease(info, after) {
		metadata = "unknown"
		if expected != nil {
			assets = "unknown"
		}
		if latest != "" {
			latestState = "unknown"
		}
	}
	return
}
