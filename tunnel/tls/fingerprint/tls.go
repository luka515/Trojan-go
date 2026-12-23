package fingerprint

import (
	"crypto/tls"
	"strings"

	"github.com/p4gefau1t/trojan-go/log"
)

func ParseCipher(s []string) []uint16 {
	all := tls.CipherSuites()
	var result []uint16
	for _, p := range s {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		found := false
		for _, q := range all {
			if q.Name == p {
				result = append(result, q.ID)
				found = true
				break
			}
		}
		if !found {
			log.Warn("invalid cipher suite", p, "skipped")
		}
	}
	return result
}
