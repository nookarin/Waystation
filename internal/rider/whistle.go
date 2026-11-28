package rider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nookarin/waystation/internal/control"
)

// Whistle asks the Station to wake one of this user's other devices by name
// (WOL-1). The request is signed with this device's key, like every Rider
// message. It returns how many LAN interfaces the packet went out on.
func (c *Client) Whistle(ctx context.Context, target string) (int, error) {
	env, err := control.SignEnvelope(c.Keys.SignPrivate, c.State.DeviceID, control.TypeWhistle,
		control.WhistleRequest{Target: target}, time.Now())
	if err != nil {
		return 0, err
	}
	body, _ := json.Marshal(env)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(c.State.StationURL, "/")+"/control/v1/whistle", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var out struct {
		Sent  int    `json:"sent"`
		Error string `json:"error"`
	}
	json.Unmarshal(data, &out)
	if resp.StatusCode != http.StatusOK {
		if out.Error == "" {
			out.Error = resp.Status
		}
		return 0, fmt.Errorf("%s", out.Error)
	}
	return out.Sent, nil
}
