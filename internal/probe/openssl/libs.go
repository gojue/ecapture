package openssl

import (
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
)

const (
	// 备选 HOOK的函数  SSL_is_init_finished \ SSL_get_wbio \ SSL_write
	MasterKeyHookFuncOpenSSL = "SSL_write"

	/*
		在boringSSL类库里，SSL_write函数调用了 SSL_do_handshake ，
		SSL_do_handshake 函数执行时，当前SSL链接握手可能还未完成，且
	*/
	// 2024: 改为 SSL_do_handshake，配合 uprobe+uretprobe 模式
	// SSL_in_init 在 Android 15 libssl.so 中从未被内部调用
	MasterKeyHookFuncBoringSSL = "SSL_do_handshake"
	MasterKeyHookFuncSSLBefore = "SSL_in_before"
	MasterKeyHookFuncSSLState  = "SSL_state"
)

var (
	/*
	* 为了读取到TLS握手完成后的client_random等密钥，必需要选择一个合适的HOOK函数。
	* SSL_write\SSL_read时，TLS握手是建立完成的，但调用过于频繁，会带来性能问题，参见https://github.com/gojue/ecapture/issues/463
	* 综合来看，合适的HOOK函数需要满足以下几个条件:
	* 1. 函数是在TLS握手完成后调用
	* 2. 函数名在动态链接库的符号表中是导出状态
	* 3. 函数是低频调用
	*
	* 在 openssl 类库中，以客户端角色调用 `SSL_connect` 或者以服务端角色 `SSL_accept` ，最终都会进入 `ssl/statem/statem.c` 的 `state_machine` 函数进行TLS握手。
	* 所以，可选范围是在这个函数内以大写`SSL`开头的函数。
	* 当使用openssl的方式为`同步`调用时，TLS握手成功会返回1，也就是`ret = 1`，即需要在这个变量赋值后，被调用的函数，才能拿到符合要求的内存数据。 `state_machine`函数内符合要求的就只有`SSL_get_wbio`了。
	* 当使用openssl的方式为`异步`调用时，还需要增加`SSL_in_before`函数。
	 */
	masterKeyHookFuncs = []string{
		"SSL_get_wbio", // openssl
		//"SSL_is_init",  // boringssl
		MasterKeyHookFuncOpenSSL,
		// 备用HOOK 函数
		//"SSL_is_init_finished",
		MasterKeyHookFuncSSLBefore,
		"SSL_do_handshake",
	}
)

var defaultSoPath = "/lib/x86_64-linux-gnu"

const (
	LinuxDefaultFilename102 = "linux_default_1_0_2"
	LinuxDefaultFilename110 = "linux_default_1_1_0"
	LinuxDefaultFilename111 = "linux_default_1_1_1"
	LinuxDefaultFilename30  = "linux_default_3_0"
	LinuxDefaultFilename31  = "linux_default_3_0"
	LinuxDefaultFilename320 = "linux_default_3_2"
	LinuxDefaultFilename330 = "linux_default_3_3"
	LinuxdDfaultFilename340 = "linux_default_3_4"
	AndroidDefaultFilename  = "android_default"

	OpenSslVersionLen = 30 // openssl version string length
)

const (
	MaxSupportedOpenSSL102Version = 'u'
	MaxSupportedOpenSSL110Version = 'l'
	MaxSupportedOpenSSL111Version = 'w'
	SupportedOpenSSL30Version12   = 12 // openssl 3.0.12
	MaxSupportedOpenSSL30Version  = 22
	MaxSupportedOpenSSL31Version  = 8
	SupportedOpenSSL32Version2    = 2 // openssl 3.2.0 ~ 3.2.2
	SupportedOpenSSL32Version3    = 3 // openssl 3.2.3
	SupportedOpenSSL32Version4    = 6 // openssl 3.2.4 ~ 3.2.6
	MaxSupportedOpenSSL32Version  = 3 // openssl 3.2.3 ~ newer
	SupportedOpenSSL33Version1    = 1 // openssl 3.3.0 ~ 3.3.1
	SupportedOpenSSL33Version2    = 2 // openssl 3.3.2
	SupportedOpenSSL33Version3    = 3 // openssl 3.3.3
	MaxSupportedOpenSSL33Version  = 7 // openssl 3.3.7
	SupportedOpenSSL34Version0    = 0 // openssl 3.4.0
	MaxSupportedOpenSSL34Version  = 7 // openssl 3.4.1 ~ 3.4.7
	SupportedOpenSSL35Version0    = 8 // openssl 3.5.0 ~ 3.5.8
	SupportedOpenSSL36Version0    = 4 // openssl 3.6.0 ~ 3.6.4
	SupportedOpenSSL40Version0    = 2 // openssl 4.0.0 ~ 4.0.2
)

var (
	ErrProbeOpensslVerNotFound         = errors.New("OpenSSL/BoringSSL version not found")
	ErrProbeOpensslVerBytecodeNotFound = errors.New("OpenSSL/BoringSSL version bytecode not found")
	OpensslNoticeVersionGuideAndroid   = "\"--ssl_version='boringssl_a_13'\" , \"--ssl_version='boringssl_a_14'\""
	OpensslNoticeVersionGuideLinux     = "\"--ssl_version='openssl x.x.x'\", support openssl 1.0.x, 1.1.x, 3.x or newer"
	OpensslNoticeUsedDefault           = "If you want to use the specific version, please set the sslVersion parameter with %s, or use \"ecapture tls --help\" for more help."
)

// opensslVersion is a parsed "openssl MAJOR.MINOR.PATCH[suffix]" version.
type opensslVersion struct {
	major, minor, patch int
	suffix              string
}

// parseOpenSSLVersion parses keys such as "openssl 1.1.1j" or "openssl 3.0.12".
// Non-OpenSSL keys (boringssl, default names) and malformed input return false.
func parseOpenSSLVersion(key string) (opensslVersion, bool) {
	var v opensslVersion
	rest, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(key)), "openssl ")
	if !ok {
		return opensslVersion{}, false
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 3 {
		return opensslVersion{}, false
	}
	nums := [3]int{}
	for i, p := range parts {
		j := 0
		for j < len(p) && p[j] >= '0' && p[j] <= '9' {
			j++
		}
		if j == 0 || j > 6 {
			return opensslVersion{}, false
		}
		n, err := strconv.Atoi(p[:j])
		if err != nil {
			return opensslVersion{}, false
		}
		nums[i] = n
		if j < len(p) {
			// only the patch component may carry a letter suffix (1.1.1j)
			if i != 2 {
				return opensslVersion{}, false
			}
			v.suffix = p[j:]
			for _, r := range v.suffix {
				if r < 'a' || r > 'z' {
					return opensslVersion{}, false
				}
			}
		}
	}
	v.major, v.minor, v.patch = nums[0], nums[1], nums[2]
	return v, true
}

// less reports whether a is an older version than b (numeric, then suffix).
func (a opensslVersion) less(b opensslVersion) bool {
	if a.major != b.major {
		return a.major < b.major
	}
	if a.minor != b.minor {
		return a.minor < b.minor
	}
	if a.patch != b.patch {
		return a.patch < b.patch
	}
	if len(a.suffix) != len(b.suffix) {
		return len(a.suffix) < len(b.suffix) // 1.1.1z < 1.1.1za
	}
	return a.suffix < b.suffix
}

// sameSeries reports whether a and b belong to one release series, the only
// range inside which an unmapped version may reuse a mapped one. OpenSSL 3 and
// later number a series MAJOR.MINOR; OpenSSL 1.x numbers it MAJOR.MINOR.PATCH
// and tells releases apart by the letter suffix.
func (a opensslVersion) sameSeries(b opensslVersion) bool {
	if a.major != b.major || a.minor != b.minor {
		return false
	}
	return a.major >= 3 || a.patch == b.patch
}

var sslVersionBpfMap map[string]string // bpf map key: ssl version, value: bpf map key

// init initial BpfMap
func init() {

	switch runtime.GOARCH {
	case "arm64":
		defaultSoPath = "/lib/aarch64-linux-gnu"
	case "loong64":
		defaultSoPath = "/lib/loongarch64-linux-gnu"
	}

	sslVersionBpfMap = map[string]string{
		// openssl 1.0.2*
		LinuxDefaultFilename102: "openssl_1_0_2a_kern.o",

		// openssl 1.1.0*
		LinuxDefaultFilename110: "openssl_1_1_0a_kern.o",

		// openssl 1.1.1*
		LinuxDefaultFilename111: "openssl_1_1_1j_kern.o",

		// openssl 3.0.* and openssl 3.1.*
		LinuxDefaultFilename30: "openssl_3_0_0_kern.o",

		// openssl 3.2.*
		LinuxDefaultFilename320: "openssl_3_2_0_kern.o",

		// boringssl
		// git repo: https://android.googlesource.com/platform/external/boringssl/+/refs/heads/android12-release
		"boringssl 1.1.1":      "boringssl_a_13_kern.o",
		"boringssl_a_13":       "boringssl_a_13_kern.o",
		"boringssl_a_14":       "boringssl_a_14_kern.o",
		"boringssl_a_15":       "boringssl_a_15_kern.o",
		"boringssl_a_16":       "boringssl_a_16_kern.o",
		"boringssl_a_17":       "boringssl_a_17_kern.o",
		AndroidDefaultFilename: "boringssl_a_13_kern.o",

		// non-Android boringssl
		// "boringssl na" is a special version for non-android
		// git repo: https://github.com/google/boringssl
		"boringssl na": "boringssl_na_kern.o",
	}

	// in openssl source files, there are 4 offset groups for all 1.1.1* version.
	// group a : 1.1.1a
	sslVersionBpfMap["openssl 1.1.1a"] = "openssl_1_1_1a_kern.o"

	// group b : 1.1.1b-1.1.1c
	sslVersionBpfMap["openssl 1.1.1b"] = "openssl_1_1_1b_kern.o"
	sslVersionBpfMap["openssl 1.1.1c"] = "openssl_1_1_1b_kern.o"

	// group c : 1.1.1d-1.1.1i
	for ch := 'd'; ch <= 'i'; ch++ {
		sslVersionBpfMap["openssl 1.1.1"+string(ch)] = "openssl_1_1_1d_kern.o"
	}

	// group e : 1.1.1j-1.1.1s
	for ch := 'j'; ch <= MaxSupportedOpenSSL111Version; ch++ {
		sslVersionBpfMap["openssl 1.1.1"+string(ch)] = "openssl_1_1_1j_kern.o"
	}

	// openssl 3.0.0 - 3.0.22
	for ch := 0; ch <= MaxSupportedOpenSSL30Version; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.0.%d", ch)] = "openssl_3_0_0_kern.o"
	}

	// support openssl 3.0.12
	// 2025-08-23  3.0.12 is a special version, the offset is different from 3.0.0 - 3.0.11, and 3.0.13 - 3.0.17, so we need to special support it
	sslVersionBpfMap[fmt.Sprintf("openssl 3.0.%d", SupportedOpenSSL30Version12)] = "openssl_3_0_12_kern.o"

	// openssl 3.1.0 - 3.1.8
	for ch := 0; ch <= MaxSupportedOpenSSL31Version; ch++ {
		// The OpenSSL 3.0 series is the same as the 3.1 series of offsets
		sslVersionBpfMap[fmt.Sprintf("openssl 3.1.%d", ch)] = "openssl_3_1_0_kern.o"
	}

	// openssl 3.2.0
	for ch := 0; ch <= SupportedOpenSSL32Version2; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.2.%d", ch)] = "openssl_3_2_0_kern.o"
	}

	// openssl 3.2.3
	sslVersionBpfMap[fmt.Sprintf("openssl 3.2.%d", SupportedOpenSSL32Version3)] = "openssl_3_2_3_kern.o"

	// openssl 3.2.4 ~ 3.2.6
	for ch := 4; ch <= SupportedOpenSSL32Version4; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.2.%d", ch)] = "openssl_3_2_4_kern.o"
	}

	// openssl 3.3.0 - 3.3.1
	for ch := 0; ch <= SupportedOpenSSL33Version1; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.3.%d", ch)] = "openssl_3_3_0_kern.o"
	}

	// openssl 3.3.2
	sslVersionBpfMap[fmt.Sprintf("openssl 3.3.%d", 2)] = "openssl_3_3_2_kern.o"

	// openssl 3.3.3 ~ 3.3.7
	for ch := SupportedOpenSSL33Version3; ch <= MaxSupportedOpenSSL33Version; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.3.%d", ch)] = "openssl_3_3_3_kern.o"
	}

	// openssl 3.4.0
	for ch := 0; ch <= SupportedOpenSSL34Version0; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.4.%d", ch)] = "openssl_3_4_0_kern.o"
	}

	// openssl 3.4.1 ~ 3.4.7
	for ch := 1; ch <= MaxSupportedOpenSSL34Version; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.4.%d", ch)] = "openssl_3_4_1_kern.o"
	}

	// openssl 3.5.0 ~ 3.5.8
	for ch := 0; ch <= SupportedOpenSSL35Version0; ch++ {
		sslVersionBpfMap[fmt.Sprintf("openssl 3.5.%d", ch)] = "openssl_3_5_0_kern.o"
	}

	// openssl 3.6.0 ~ 3.6.2
	for ch := 0; ch <= SupportedOpenSSL36Version0; ch++ {
		// 2026-06-15 经确认， 3.6.0~3.6.2 的 偏移地址跟 3.5.0 是一样的，所以也使用 openssl_3_5_0_kern.o 的偏移地址
		sslVersionBpfMap[fmt.Sprintf("openssl 3.6.%d", ch)] = "openssl_3_5_0_kern.o"
	}

	// openssl 4.0.0 ~ 4.0.1
	for ch := 0; ch <= SupportedOpenSSL40Version0; ch++ {
		// 2026-06-15 经确认， 4.0.0 ~ 4.0.1 的 偏移地址跟 3.5.0 是一样的，所以 4.0.0 也使用 openssl_3_5_0_kern.o 的偏移地址
		sslVersionBpfMap[fmt.Sprintf("openssl 4.0.%d", ch)] = "openssl_3_5_0_kern.o"
	}

	// openssl 1.1.0a - 1.1.0l
	for ch := 'a'; ch <= MaxSupportedOpenSSL110Version; ch++ {
		sslVersionBpfMap["openssl 1.1.0"+string(ch)] = "openssl_1_1_0a_kern.o"
	}

	// openssl 1.0.2a - 1.0.2u
	for ch := 'a'; ch <= MaxSupportedOpenSSL102Version; ch++ {
		sslVersionBpfMap["openssl 1.0.2"+string(ch)] = "openssl_1_0_2a_kern.o"
	}
}
