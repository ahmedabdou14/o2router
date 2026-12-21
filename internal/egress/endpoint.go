package egress

import (
	"errors"
	"net/url"

	"github.com/ahmedabdou14/o2router/internal/netutil"
)

// CheckEndpointURL validates an operator-configured outbound endpoint: an
// absolute http(s) URL with a host and no embedded credentials. Plain http is
// accepted for a loopback host, or for any host when allowHTTP is set. The
// errors carry no prefix so callers can name the setting.
func CheckEndpointURL(rawURL string, allowHTTP bool) error {
	u, err := url.Parse(rawURL)
	switch {
	case err != nil || u.Scheme == "" || u.Hostname() == "":
		return errors.New("invalid URL")
	case u.User != nil:
		return errors.New("URL must not embed credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowHTTP || netutil.IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return errors.New("plain http to a non-loopback host requires allow_http: true")
	}
	return errors.New("URL scheme must be http or https")
}
