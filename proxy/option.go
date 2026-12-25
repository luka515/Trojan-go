package proxy

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	neturl "net/url"
	"os"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/p4gefau1t/trojan-go/common"
	"github.com/p4gefau1t/trojan-go/constant"
	"github.com/p4gefau1t/trojan-go/log"
	"github.com/p4gefau1t/trojan-go/option"
)

type Option struct {
	path *string
}

func (o *Option) Name() string {
	return Name
}

func detectAndReadConfig(file string) ([]byte, bool, error) {
	isJSON := false
	switch {
	case strings.HasSuffix(file, ".json"):
		isJSON = true
	case strings.HasSuffix(file, ".yaml"), strings.HasSuffix(file, ".yml"):
		isJSON = false
	default:
		log.Fatalf("unsupported config format: %s. use .yaml or .json instead.", file)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		return nil, false, err
	}
	return data, isJSON, nil
}

func loadConfigFileOrDefault(specifiedPath string) ([]byte, bool, error) {
	if specifiedPath != "" {
		return detectAndReadConfig(specifiedPath)
	}
	defaultConfigPath := []string{
		"config.json",
		"config.yml",
		"config.yaml",
	}
	var lastErr error
	for _, file := range defaultConfigPath {
		data, isJSON, err := detectAndReadConfig(file)
		if err == nil {
			return data, isJSON, nil
		}
		lastErr = err
	}
	return nil, false, lastErr
}

func (o *Option) Handle() error {
	if *o.path == "" {
		log.Warn("no specified config file, use default path to detect config file")
	}
	data, isJSON, err := loadConfigFileOrDefault(*o.path)
	if err != nil || data == nil {
		if *o.path != "" && err != nil {
			log.Fatal(err)
		}
		log.Fatal("no valid config")
	}

	log.Info("trojan-go", constant.Version, "initializing")
	proxy, err := NewProxyFromConfigData(data, isJSON)
	if err != nil {
		log.Fatal(err)
	}
	if err := proxy.Run(); err != nil {
		log.Fatal(err)
	}
	return nil
}

func (o *Option) Priority() int {
	return -1
}

type linkExtractConfig struct {
	LocalPort int      `json:"local_port" yaml:"local-port"`
	Password  []string `json:"password" yaml:"password"`
	SSL       struct {
		SNI  string   `json:"sni" yaml:"sni"`
		ALPN []string `json:"alpn" yaml:"alpn"`
		ACME struct {
			Domains []string `json:"domains" yaml:"domains"`
		} `json:"acme" yaml:"acme"`
	} `json:"ssl" yaml:"ssl"`
}

type PrintLinkOption struct {
	enabled    *bool
	publicHost *string
	configPath *string
}

func (o *PrintLinkOption) Name() string {
	return Name + "_PRINT_LINK"
}

func (o *PrintLinkOption) Priority() int {
	return 20
}

func (o *PrintLinkOption) Handle() error {
	if o.enabled == nil || !*o.enabled {
		return common.NewError("print-link disabled")
	}
	cfgPath := ""
	if o.configPath != nil {
		cfgPath = *o.configPath
	}
	data, isJSON, err := loadConfigFileOrDefault(cfgPath)
	if err != nil {
		log.Fatalf("failed to load config file for -print-link: %v", err)
	}

	var parsed linkExtractConfig
	if isJSON {
		err = json.Unmarshal(data, &parsed)
	} else {
		err = yaml.Unmarshal(data, &parsed)
	}
	if err != nil {
		log.Fatalf("failed to parse config file: %v", err)
	}
	if len(parsed.Password) == 0 || parsed.Password[0] == "" {
		log.Fatal("config contains no password entry")
	}

	port := parsed.LocalPort
	if port <= 0 {
		port = 443
	}
	sni := strings.TrimSpace(parsed.SSL.SNI)
	if sni == "" && len(parsed.SSL.ACME.Domains) > 0 {
		sni = strings.TrimSpace(parsed.SSL.ACME.Domains[0])
	}
	host := ""
	if o.publicHost != nil {
		host = strings.TrimSpace(*o.publicHost)
	}
	if host == "" {
		host = sni
	}
	if host == "" {
		host = "your-domain.example.com"
	}

	alpn := parsed.SSL.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	q := neturl.Values{}
	q.Set("security", "tls")
	if sni != "" {
		q.Set("sni", sni)
	}
	q.Set("alpn", strings.Join(alpn, ","))
	q.Set("fp", "chrome")

	shareURI := &neturl.URL{
		Scheme:   "trojan",
		User:     neturl.User(parsed.Password[0]),
		Host:     net.JoinHostPort(host, strconv.Itoa(port)),
		RawQuery: q.Encode(),
		Fragment: "Trojan-Go",
	}

	fmt.Println("=== Standard Universal Share URI ===")
	fmt.Println(shareURI.String())
	fmt.Println("")
	fmt.Println("=== Mihomo / Clash Proxy Snippet ===")
	fmt.Printf("- name: \"Trojan-Go\"\n  type: trojan\n  server: %s\n  port: %d\n  password: %q\n  udp: true\n  sni: %q\n  client-fingerprint: chrome\n  alpn:\n",
		host, port, parsed.Password[0], sni)
	for _, a := range alpn {
		fmt.Printf("    - %s\n", a)
	}
	return nil
}

func init() {
	cfgFlag := flag.String("config", "", "Trojan-Go config filename (.yaml/.yml/.json)")
	option.RegisterHandler(&Option{
		path: cfgFlag,
	})
	option.RegisterHandler(&PrintLinkOption{
		enabled:    flag.Bool("print-link", false, "Print universal trojan:// URI and client config snippet from config file"),
		publicHost: flag.String("public-host", "", "Override public server hostname/IP when using -print-link"),
		configPath: cfgFlag,
	})
	option.RegisterHandler(&StdinOption{
		format:       flag.String("stdin-format", "disabled", "Read from standard input (yaml/json)"),
		suppressHint: flag.Bool("stdin-suppress-hint", false, "Suppress hint text"),
	})
}

type StdinOption struct {
	format       *string
	suppressHint *bool
}

func (o *StdinOption) Name() string {
	return Name + "_STDIN"
}

func (o *StdinOption) Handle() error {
	isJSON, e := o.isFormatJson()
	if e != nil {
		return e
	}

	if o.suppressHint == nil || !*o.suppressHint {
		fmt.Printf("Trojan-Go %s (%s/%s)\n", constant.Version, runtime.GOOS, runtime.GOARCH)
		if isJSON {
			fmt.Println("Reading JSON configuration from stdin.")
		} else {
			fmt.Println("Reading YAML configuration from stdin.")
		}
	}

	data, e := io.ReadAll(bufio.NewReader(os.Stdin))
	if e != nil {
		log.Fatalf("Failed to read from stdin: %s", e.Error())
	}

	proxy, err := NewProxyFromConfigData(data, isJSON)
	if err != nil {
		log.Fatal(err)
	}
	err = proxy.Run()
	if err != nil {
		log.Fatal(err)
	}

	return nil
}

func (o *StdinOption) Priority() int {
	return 0
}

func (o *StdinOption) isFormatJson() (isJson bool, e error) {
	if o.format == nil {
		return false, common.NewError("format specifier is nil")
	}
	if *o.format == "disabled" {
		return false, common.NewError("reading from stdin is disabled")
	}
	return strings.ToLower(*o.format) == "json", nil
}
