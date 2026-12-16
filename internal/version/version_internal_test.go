// Copyright (c) 2022 NTT Communications Corporation
//
// This software is released under the MIT License.
// see https://github.com/nttcom/pola/blob/main/LICENSE

package version

import (
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/assert"
)

const testRevision = "abc123"

func TestVersion_Default(t *testing.T) {
	t.Parallel()

	assert.Equal(t, devVersion, Version())
}

func TestGet(t *testing.T) {
	t.Parallel()

	info := Get()
	assert.Equal(t, devVersion, info.Version)
	assert.Equal(t, runtime.Version(), info.GoVersion)
}

func TestGetWith(t *testing.T) {
	t.Parallel()

	info := getWith("1.2.3")
	assert.Equal(t, "1.2.3", info.Version)
	assert.Equal(t, runtime.Version(), info.GoVersion)
}

func TestVcsSettings(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		settings     []debug.BuildSetting
		wantRevision string
		wantTime     string
		wantModified bool
	}{
		{
			name: "vcs info present and clean",
			settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: testRevision},
				{Key: "vcs.time", Value: "2026-08-14T00:00:00Z"},
				{Key: "vcs.modified", Value: "false"},
			},
			wantRevision: testRevision,
			wantTime:     "2026-08-14T00:00:00Z",
			wantModified: false,
		},
		{
			name: "vcs info present and modified",
			settings: []debug.BuildSetting{
				{Key: "vcs.revision", Value: testRevision},
				{Key: "vcs.modified", Value: "true"},
			},
			wantRevision: testRevision,
			wantModified: true,
		},
		{
			name:         "no vcs info",
			settings:     []debug.BuildSetting{{Key: "GOARCH", Value: "amd64"}},
			wantRevision: "",
			wantTime:     "",
			wantModified: false,
		},
		{
			name:         "no settings",
			settings:     nil,
			wantRevision: "",
			wantTime:     "",
			wantModified: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			revision, ts, modified := vcsSettings(tt.settings)
			assert.Equal(t, tt.wantRevision, revision)
			assert.Equal(t, tt.wantTime, ts)
			assert.Equal(t, tt.wantModified, modified)
		})
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()

	reader := func(v string, ok bool) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: v}}, ok
		}
	}

	tests := []struct {
		name string
		v    string
		read func() (*debug.BuildInfo, bool)
		want string
	}{
		{"ldflags version wins", "1.2.3", reader("v9.9.9", true), "1.2.3"},
		{"module version used for go install", devVersion, reader("v1.4.1", true), "1.4.1"},
		{"local build (devel)", devVersion, reader("(devel)", true), devVersion},
		{"empty module version", devVersion, reader("", true), devVersion},
		{"no build info", devVersion, reader("", false), devVersion},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, resolve(tt.v, tt.read))
		})
	}
}
