package keqwrt

import (
	"crypto/rand"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

type subscriptionHWID struct {
	Mode  string `json:"mode,omitempty"`
	Value string `json:"value,omitempty"`
	Model string `json:"model,omitempty"`
}

var (
	hwidPattern     = regexp.MustCompile(`^[A-Za-z0-9=-]{10,64}$`)
	modelPattern    = regexp.MustCompile(`^[ -~]{0,128}$`)
	errHWIDRequired = errors.New("The provider requires a valid HWID for this subscription.")
	errHWIDLimit    = errors.New("The provider's device limit for this subscription has been reached.")
)

func parseSubscriptionHWID(mode, value, model string) (subscriptionHWID, error) {
	if !modelPattern.MatchString(model) {
		return subscriptionHWID{}, errors.New("Enter a router model of at most 128 characters using Latin letters, digits and punctuation.")
	}
	switch mode {
	case "", "auto":
		return subscriptionHWID{Model: model}, nil
	case "off":
		return subscriptionHWID{Mode: mode, Model: model}, nil
	case "custom":
		if !hwidPattern.MatchString(value) {
			return subscriptionHWID{}, errors.New("Enter an HWID of 10–64 characters using Latin letters, digits, = or -.")
		}
		return subscriptionHWID{Mode: mode, Value: value, Model: model}, nil
	default:
		return subscriptionHWID{}, errors.New("Unsupported HWID setting.")
	}
}

func (h subscriptionHWID) resolve(statePath string) (string, error) {
	switch h.Mode {
	case "custom":
		return h.Value, nil
	case "off":
		return "", nil
	}

	st, err := LoadState(statePath)
	if err != nil {
		return "", err
	}
	if st.RouterHWID != "" {
		return st.RouterHWID, nil
	}
	st, err = ModifyState(statePath, func(current *State) error {
		if current.RouterHWID == "" {
			current.RouterHWID = strings.ToLower(rand.Text())
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return st.RouterHWID, nil
}

func setSubscriptionHeaders(req *http.Request, hwid, model string) {
	if hwid != "" {
		req.Header.Set("X-Hwid", hwid)
		req.Header.Set("X-Device-Os", "OpenWrt")
		if model != "" {
			req.Header.Set("X-Device-Model", model)
		}
	}
}

func checkFetchRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	original := via[0].URL
	if !strings.EqualFold(original.Host, req.URL.Host) || (original.Scheme == "https" && req.URL.Scheme != "https") {
		req.Header.Del("X-Hwid")
		req.Header.Del("X-Device-Os")
		req.Header.Del("X-Device-Model")
	}
	return nil
}

func subscriptionHWIDError(h http.Header) error {
	if strings.EqualFold(h.Get("X-Hwid-Max-Devices-Reached"), "true") || strings.EqualFold(h.Get("X-Hwid-Limit"), "true") {
		return errHWIDLimit
	}
	if strings.EqualFold(h.Get("X-Hwid-Not-Supported"), "true") {
		return errHWIDRequired
	}
	return nil
}
