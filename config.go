package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Config struct {
	Listen      string       `json:"listen"`
	DataDir     string       `json:"data_dir"`
	APIToken    string       `json:"api_token"`
	EPSSAlert   float64      `json:"epss_alert"`
	SentinelOne S1Config     `json:"sentinelone"`
	Notify      NotifyConfig `json:"notify"`
	Every       struct {
		KEV  int `json:"kev_minutes"`
		EPSS int `json:"epss_minutes"`
	} `json:"every"`
}

func defaultConfig() Config {
	var c Config
	c.Listen = "127.0.0.1:8088"
	c.EPSSAlert = 0.10
	c.Every.KEV = 60
	c.Every.EPSS = 360
	return c
}

// defaultConfigPath: $STAFF_CONFIG, next to the program, then staff/ in the user config folder. The
// working directory is not searched: a config.json in a folder someone else wrote must not take
// effect, since it decides where the SentinelOne token and the alerts are sent.
func defaultConfigPath() string {
	if p := os.Getenv("STAFF_CONFIG"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "config.json")
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		return filepath.Join(dir, "staff", "config.json")
	}
	return "config.json"
}

// checkListen refuses to show the data to the network without a token.
func (c *Config) checkListen() error {
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	ip := net.ParseIP(host)
	if c.APIToken != "" || host == "localhost" || ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("listen is %s, which other machines can reach: set api_token (or STAFF_API_TOKEN) first", c.Listen)
}

// allowedHost reports whether a request's Host header names this console. A website that points
// its own name at 127.0.0.1 (DNS rebinding) could otherwise read the data through the browser.
func (c *Config) allowedHost(h string) bool {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return false
	}
	ok := []string{net.JoinHostPort(host, port), "localhost:" + port, "127.0.0.1:" + port, "[::1]:" + port}
	if u, err := url.Parse(c.Notify.ConsoleURL); err == nil && u.Host != "" {
		ok = append(ok, u.Host) // behind a reverse proxy
	}
	for _, x := range ok {
		if strings.EqualFold(x, h) {
			return true
		}
	}
	return false
}

// LoadConfig reads the JSON file if it exists; a missing file means defaults.
func LoadConfig(path string) (Config, error) {
	c := defaultConfig()
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	case !errors.Is(err, os.ErrNotExist):
		return c, err
	}
	if v := os.Getenv("STAFF_API_TOKEN"); v != "" {
		c.APIToken = v
	}
	if err := c.SentinelOne.check(); err != nil {
		return c, err
	}
	if err := c.Notify.check(); err != nil {
		return c, err
	}
	if c.DataDir == "" {
		home, _ := os.UserHomeDir()
		c.DataDir = filepath.Join(home, ".staff")
	}
	if c.EPSSAlert <= 0 || c.EPSSAlert >= 1 {
		c.EPSSAlert = 0.10
	}
	if c.Every.KEV < 5 {
		c.Every.KEV = 60
	}
	if c.Every.EPSS < 5 {
		c.Every.EPSS = 360
	}
	return c, nil
}

func minutes(n int) time.Duration { return time.Duration(n) * time.Minute }
