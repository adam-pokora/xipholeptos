package proxy

import "xipholeptos/internal/config"

var testTLSConfig = config.TLSConfig{
	MinVersion: "1.2",
	MaxVersion: "1.3",
	CipherSuites: []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	},
	Curves: []string{"X25519", "CurveP256"},
}
