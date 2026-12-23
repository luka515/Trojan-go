package proxy

import "github.com/p4gefau1t/trojan-go/config"

type MetricsConfig struct {
	Enabled bool   `json:"enabled" yaml:"enabled"`
	Addr    string `json:"addr" yaml:"addr"`
	Pprof   bool   `json:"pprof" yaml:"pprof"`
}

type Config struct {
	RunType  string        `json:"run_type" yaml:"run-type"`
	LogLevel int           `json:"log_level" yaml:"log-level"`
	LogFile  string        `json:"log_file" yaml:"log-file"`
	Metrics  MetricsConfig `json:"metrics" yaml:"metrics"`
}

func init() {
	config.RegisterConfigCreator(Name, func() interface{} {
		return &Config{
			LogLevel: 1,
			Metrics: MetricsConfig{
				Enabled: false,
				Addr:    "127.0.0.1:9090",
				Pprof:   false,
			},
		}
	})
}
