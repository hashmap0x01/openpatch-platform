package httpapi

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/openpatch/server/internal/model"
)

var (
	systemdUnitPattern = regexp.MustCompile(`^[A-Za-z0-9@._:\\-]{1,128}$`)
	processNamePattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	probeNamePattern   = regexp.MustCompile(`^[A-Za-z0-9 ._:/()-]{1,80}$`)
)

// ValidateHealthProbe checks an operator-supplied probe definition. Probes are
// structured and typed: the server never accepts free-form shell text, so a
// network caller cannot inject a command through a probe.
func ValidateHealthProbe(p *model.HealthProbe) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Target = strings.TrimSpace(p.Target)
	p.Expected = strings.TrimSpace(p.Expected)
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	if !probeNamePattern.MatchString(p.Name) {
		return errors.New("probe name must be 1-80 characters: letters, digits, spaces and . _ : / ( ) -")
	}
	if p.TimeoutSeconds == 0 {
		p.TimeoutSeconds = 10
	}
	if p.TimeoutSeconds < 1 || p.TimeoutSeconds > 60 {
		return errors.New("timeout_seconds must be between 1 and 60")
	}
	if p.Retries < 0 || p.Retries > 5 {
		return errors.New("retries must be between 0 and 5")
	}
	switch p.Kind {
	case "systemd-active":
		if !systemdUnitPattern.MatchString(p.Target) {
			return errors.New("systemd-active target must be a unit name such as nginx.service")
		}
		if p.Expected != "" {
			return errors.New("systemd-active does not use expected; leave it empty")
		}
	case "process-alive":
		if !processNamePattern.MatchString(p.Target) {
			return errors.New("process-alive target must be a process name without paths or spaces")
		}
	case "tcp-port":
		host, port, ok := splitHostPort(p.Target)
		if !ok || host == "" || port < 1 || port > 65535 {
			return errors.New("tcp-port target must be host:port with a port from 1 to 65535")
		}
	case "http-get":
		parsed, err := url.Parse(p.Target)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return errors.New("http-get target must be an http(s) URL with a host")
		}
		if len(p.Expected) > 200 {
			return errors.New("expected text must be 200 characters or fewer")
		}
	default:
		return fmt.Errorf("probe kind must be one of systemd-active, tcp-port, http-get, process-alive")
	}
	return nil
}

func splitHostPort(target string) (string, int, bool) {
	idx := strings.LastIndex(target, ":")
	if idx <= 0 || idx == len(target)-1 {
		return "", 0, false
	}
	port := 0
	for _, r := range target[idx+1:] {
		if r < '0' || r > '9' {
			return "", 0, false
		}
		port = port*10 + int(r-'0')
		if port > 65535 {
			return "", 0, false
		}
	}
	return target[:idx], port, true
}
