package model

import (
	"errors"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// BotMonitorConfig has no enforcement mode. Each prefix owns one budget
// across all its resources. Exclusions take precedence over the longest match.
type BotMonitorConfig struct {
	Mode          string   `json:"mode"`
	Prefixes      []string `json:"prefixes"`
	ExcludePaths  []string `json:"exclude_paths"`
	KeyType       string   `json:"key_type"`
	KeyName       string   `json:"key_name"`
	ResourceParam string   `json:"resource_param"`
	WindowSec     int      `json:"window_sec"`
	Requests      int      `json:"requests"`
	Resources     int      `json:"resources"`
	Sequence      int      `json:"sequence"`
	Concurrent    int      `json:"concurrent"`
}

func (c BotMonitorConfig) Normalized() BotMonitorConfig {
	if c.Mode == "" {
		c.Mode = "off"
	}
	if c.KeyType == "" {
		c.KeyType = "ip"
	}
	if c.Prefixes == nil {
		c.Prefixes = []string{"/"}
	}
	c.Prefixes = slices.Clone(c.Prefixes)
	c.ExcludePaths = append([]string{}, c.ExcludePaths...)
	if c.WindowSec == 0 {
		c.WindowSec = 60
	}
	if c.Requests == 0 {
		c.Requests = 120
	}
	if c.Resources == 0 {
		c.Resources = 40
	}
	if c.Sequence == 0 {
		c.Sequence = 12
	}
	if c.Concurrent == 0 {
		c.Concurrent = 10
	}
	return c
}

func (c BotMonitorConfig) Validate() error {
	if c.Mode != "off" && c.Mode != "observe" {
		return errors.New("行为反爬仅支持关闭或观察")
	}
	if c.WindowSec < 5 || c.WindowSec > 3600 || c.Requests < 2 || c.Requests > 100000 ||
		c.Resources < 2 || c.Resources > 128 || c.Sequence < 3 || c.Sequence > 100 || c.Concurrent < 2 || c.Concurrent > 1000 {
		return errors.New("行为反爬时间窗口或阈值超出范围")
	}
	if c.KeyType != "ip" && c.KeyType != "cookie" && c.KeyType != "header" ||
		c.KeyType == "ip" && c.KeyName != "" || c.KeyType != "ip" && (!httpguts.ValidHeaderFieldName(c.KeyName) || len(c.KeyName) > 128) {
		return errors.New("行为反爬统计标识无效，请检查 Cookie 或请求头名称")
	}
	if len(c.ResourceParam) > 64 || strings.ContainsAny(c.ResourceParam, " \t\r\n?&#=") {
		return errors.New("行为反爬资源参数名无效")
	}
	if len(c.Prefixes) == 0 || len(c.Prefixes) > 32 || len(c.ExcludePaths) > 32 {
		return errors.New("请设置 1–32 个观察前缀，排除前缀最多 32 个")
	}
	for _, paths := range [][]string{c.Prefixes, c.ExcludePaths} {
		for i, p := range paths {
			if !strings.HasPrefix(p, "/") || len(p) > 256 || strings.ContainsAny(p, "*?#\r\n\t ") || slices.Contains(paths[:i], p) {
				return errors.New("行为反爬路径须为不重复的 / 开头前缀，不能包含通配符或查询串")
			}
		}
	}
	return nil
}
