package push

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/nexus-uw/simple-package-monitor/internal/api"
)

// Enroll exchanges a one-time code for a host bearer token.
// A nil client uses NewHTTPSClient. The code and token are not included in errors.
// Success is HTTP 201. HTTP 401 means the code is invalid or expired.
func Enroll(ctx context.Context, client *http.Client, serverURL, name, code string) (string, error) {
	name = strings.TrimSpace(name)
	code = strings.TrimSpace(code)
	if name == "" || code == "" {
		return "", errors.New("host name and enroll code are required")
	}
	origin, err := Origin(serverURL)
	if err != nil {
		return "", err
	}
	origin.Path = api.V1 + "enroll"
	if client == nil {
		client = NewHTTPSClient()
	}
	body, err := json.Marshal(struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}{Name: name, Code: code})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", redact(err, code)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusCreated:
		var out struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil || out.Token == "" {
			return "", errors.New("server response did not include a token")
		}
		return out.Token, nil
	case http.StatusUnauthorized:
		return "", errors.New("enroll code is invalid or expired")
	case http.StatusConflict:
		return "", errors.New("host already exists")
	default:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", errors.New("enroll failed")
	}
}
