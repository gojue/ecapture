package proc

import (
	"debug/buildinfo"
	"errors"
	"go/version"
	"strconv"
	"strings"
)

const (
	goVersionPrefix = "Go cmd/compile"
)

// ErrVersionNotFound is returned when we can't find Go version info from a binary
var ErrVersionNotFound = errors.New("version info not found")

// GoVersion represents Go toolchain version that a binary is built with.
type GoVersion struct {
	major int
	minor int
}

// After returns true if it is greater than major.minor
func (v *GoVersion) After(major, minor int) bool {
	if v.major > major {
		return true
	}
	if v.major == major && v.minor > minor {
		return true
	}
	return false
}

// ExtraceGoVersion extracts Go version info from a binary that is built with Go toolchain
func ExtraceGoVersion(path string) (*GoVersion, error) {
	bi, e := buildinfo.ReadFile(path)
	if e != nil {
		return nil, ErrVersionNotFound
	}
	gv, err := parseGoVersion(bi.GoVersion)
	if err != nil {
		return nil, err
	}
	return gv, nil
}

func parseGoVersion(r string) (*GoVersion, error) {
	ver := strings.TrimPrefix(r, goVersionPrefix)

	if strings.HasPrefix(ver, "go") {
		v := strings.SplitN(ver[2:], ".", 3)
		var major, minor int
		var err error

		major, err = strconv.Atoi(v[0])
		if err != nil {
			return nil, err
		}

		if len(v) >= 2 {
			minor, err = strconv.Atoi(v[1])
			if err != nil {
				// Release candidates and betas have no patch number and put a
				// suffix on the minor version instead, e.g. "go1.26rc1".
				// version.Lang reduces such versions to "go1.26" and returns
				// "" for anything it does not recognise as a Go version.
				lang := version.Lang(ver)
				if lang == "" {
					return nil, err
				}
				_, langMinor, _ := strings.Cut(lang, ".")
				m, langErr := strconv.Atoi(langMinor)
				if langErr != nil {
					return nil, err
				}
				minor = m
			}
		}

		return &GoVersion{
			major: major,
			minor: minor,
		}, nil
	}
	return nil, ErrVersionNotFound
}
