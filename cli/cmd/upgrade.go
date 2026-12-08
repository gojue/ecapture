package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/gojue/ecapture/v2/pkg/upgrade"
)

const urlReleases = "https://api.github.com"
const urlReleasesCN = "https://image.cnxct.com"
const apiReleases string = "/repos/gojue/ecapture/releases/latest"

var (
	ErrOsArchNotFound       = errors.New("new tag found, but no os/arch match")
	ErrAheadOfLatestVersion = errors.New("local version is ahead of latest version")
)

func upgradeCheck(ctx context.Context) (string, string, error) {

	// uname -a
	var uname unix.Utsname
	err := unix.Uname(&uname)
	if err != nil {
		return "", "", fmt.Errorf("error getting uname: %w", err)
	}
	var useragent = fmt.Sprintf("eCapture Cli (%s %s %s)",
		byteToString(uname.Sysname[:]), // 系统名称
		byteToString(uname.Release[:]), // 版本号
		byteToString(uname.Machine[:]), // 机器类型
	)
	arch, err := releaseArch(byteToString(uname.Machine[:]))
	if err != nil {
		return "", "", err
	}
	rex := regexp.MustCompile(`([^:]*):v?(\d+\.\d+\.\d+)[^:]*:[^:]*`)
	verMatch := rex.FindStringSubmatch(GitVersion)
	if len(verMatch) <= 2 {
		return "", "", fmt.Errorf("error matching version: %s, verMatch:%v", GitVersion, verMatch)
	}
	var os = "linux"
	if strings.Contains(verMatch[1], "ecap_android") {
		os = "android"
	}
	githubResp, err := upgrade.GetLatestVersion(useragent, fmt.Sprintf("%s%s?ver=%s", urlReleasesCN, apiReleases, GitVersion), ctx)
	if err != nil {
		return "", "", fmt.Errorf("error getting latest version: %w", err)
	}

	comp, err := upgrade.CheckVersion(verMatch[2], githubResp.TagName)
	if err != nil {
		return "", "", fmt.Errorf("error checking version: %w", err)
	}

	if comp >= 0 {
		return "", "", ErrAheadOfLatestVersion
	}

	// "name": "ecapture-v0.8.12-android-amd64.tar.gz",
	var targetAsset = fmt.Sprintf("ecapture-%s-%s-%s.tar.gz", githubResp.TagName, os, arch)
	for _, asset := range githubResp.Assets {
		if asset.Name == targetAsset {
			return githubResp.TagName, asset.BrowserDownloadURL, nil
		}
	}
	return "", "", ErrOsArchNotFound
}

func releaseArch(machine string) (string, error) {
	switch machine {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64":
		return "arm64", nil
	case "loongarch64", "loong64":
		return "loong64", nil
	default:
		return "", fmt.Errorf("unsupported release architecture: %s", machine)
	}
}

func byteToString(b []byte) string {
	n := 0
	for n < len(b) && b[n] != 0 {
		n++
	}
	return string(b[:n])
}

// noUpgradeCheckEnv disables the release check like --no-upgrade-check.
const noUpgradeCheckEnv = "ECAPTURE_NO_UPGRADE_CHECK"

// upgradeCheckDisabled reports whether the occasional release check is opted
// out, through --no-upgrade-check or a true value (1, true, yes, on) of
// ECAPTURE_NO_UPGRADE_CHECK.
func upgradeCheckDisabled(flagValue bool) bool {
	if flagValue {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv(noUpgradeCheckEnv))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
