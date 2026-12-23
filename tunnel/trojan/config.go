package trojan

import "github.com/p4gefau1t/trojan-go/config"

type Config struct {
	LocalHost             string      `json:"local_addr" yaml:"local-addr"`
	LocalPort             int         `json:"local_port" yaml:"local-port"`
	RemoteHost            string      `json:"remote_addr" yaml:"remote-addr"`
	RemotePort            int         `json:"remote_port" yaml:"remote-port"`
	DisableHTTPCheck      bool        `json:"disable_http_check" yaml:"disable-http-check"`
	FallbackProxyProtocol bool        `json:"fallback_proxy_protocol" yaml:"fallback-proxy-protocol"`
	AuthTimeout           int         `json:"auth_timeout" yaml:"auth-timeout"`
	Padding               bool        `json:"padding" yaml:"padding"`
	MySQL                 MySQLConfig `json:"mysql" yaml:"mysql"`
	API                   APIConfig   `json:"api" yaml:"api"`
}

type MySQLConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

type APIConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
}

func init() {
	config.RegisterConfigCreator(Name, func() interface{} {
		return &Config{
			AuthTimeout: 15,
		}
	})
}
