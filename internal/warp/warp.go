// Package warp registers Cloudflare WARP identities through the public
// device-enrollment API and renders them as a WireGuard profile pool. It is
// the only place that knows Cloudflare's enrollment protocol; the service
// layer consumes identities and profiles through this narrow surface.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"onesocks/internal/parser"
)

// DefaultAPIURL is the public device-enrollment endpoint.
const DefaultAPIURL = "https://api.cloudflareclient.com/v0a2158/reg"

// PoolURL marks the subscription that holds registered identities; such
// subscriptions are managed by registration instead of network fetches.
const PoolURL = "warp://pool"

// DefaultName names the pool subscription created by the first registration.
const DefaultName = "WARP"

// PeerFallback is the WARP peer applied when a profile omits an endpoint.
// The anycast IP is used directly instead of the engage.cloudflareclient.com
// name: WireGuard needs no DNS, and a domain endpoint breaks wherever a
// local resolver rewrites answers (fake-IP VPN layers) or maps the UDP flow
// unstably.
const PeerFallback = "162.159.192.1:2408"

// MaxPerCall bounds one registration call; the enrollment endpoint rate-limits
// sustained bursts and callers should spread larger pools over several calls.
const MaxPerCall = 50

// Identity is one registered WARP device in WireGuard terms.
type Identity struct {
	PrivateKey string
	Address4   string
	Address6   string
	PeerKey    string
	Reserved   []byte
}

type enrollmentResponse struct {
	Config struct {
		ClientID  string `json:"client_id"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
		Peers []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
	} `json:"config"`
}

// Register enrolls count new identities, retrying transient failures with
// backoff. It returns whatever succeeded plus one warning per failure; a
// caller should treat zero identities as a failed call.
func Register(ctx context.Context, client *http.Client, apiURL string, count int) ([]Identity, []string) {
	var identities []Identity
	var warnings []string
	backoff := 2 * time.Second
	for len(identities) < count {
		identity, err := registerOnce(ctx, client, apiURL)
		if err != nil {
			warnings = append(warnings, err.Error())
			if ctx.Err() != nil {
				break
			}
			time.Sleep(backoff)
			backoff = min(backoff*2, 30*time.Second)
			continue
		}
		backoff = 2 * time.Second
		identities = append(identities, identity)
	}
	return identities, warnings
}

func registerOnce(ctx context.Context, client *http.Client, apiURL string) (Identity, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, fmt.Errorf("key generation failed: %w", err)
	}
	publicKey := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	body, err := json.Marshal(map[string]string{
		"install_id": "", "fcm_token": "", "refresh_token": "",
		"timezone": "Asia/Shanghai", "locale": "en_US",
		"model": "PC", "device_model": "pc", "key": publicKey,
	})
	if err != nil {
		return Identity{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return Identity{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := client.Do(req)
	if err != nil {
		return Identity{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return Identity{}, fmt.Errorf("enrollment response read failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return Identity{}, fmt.Errorf("enrollment returned HTTP %d", resp.StatusCode)
	}
	var enrolled enrollmentResponse
	if err := json.Unmarshal(data, &enrolled); err != nil {
		return Identity{}, errors.New("enrollment response was not valid JSON")
	}
	config := enrolled.Config
	if config.ClientID == "" || len(config.Peers) == 0 || config.Peers[0].PublicKey == "" || config.Interface.Addresses.V4 == "" {
		return Identity{}, errors.New("enrollment response is missing key material")
	}
	decoded, err := base64.StdEncoding.DecodeString(config.ClientID)
	if err != nil || len(decoded) < 3 {
		return Identity{}, errors.New("enrollment client_id is not decodable base64")
	}
	return Identity{
		PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes()),
		Address4:   config.Interface.Addresses.V4,
		Address6:   config.Interface.Addresses.V6,
		PeerKey:    config.Peers[0].PublicKey,
		Reserved:   decoded[len(decoded)-3:],
	}, nil
}

// PoolConf renders identities as a multi-section WireGuard profile; the
// parser is the single source of truth for the document schema, so service
// code always goes through Parse instead of building node JSON directly.
func PoolConf(identities []Identity) string {
	var sections strings.Builder
	sections.WriteString("# OneSocks WARP pool: one [Interface] per registered identity\n")
	for i, identity := range identities {
		fmt.Fprintf(&sections, "[Interface]\nPrivateKey = %s\nAddress = %s/32\n", identity.PrivateKey, identity.Address4)
		if identity.Address6 != "" {
			fmt.Fprintf(&sections, "Address = %s/128\n", identity.Address6)
		}
		sections.WriteString("MTU = 1280\nReserved = ")
		for j, byteValue := range identity.Reserved {
			if j > 0 {
				sections.WriteByte(',')
			}
			sections.WriteString(strconv.Itoa(int(byteValue)))
		}
		sections.WriteString("\n\n[Peer]\nPublicKey = ")
		sections.WriteString(identity.PeerKey)
		sections.WriteString("\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = ")
		sections.WriteString(PeerFallback)
		sections.WriteString("\n")
		if i < len(identities)-1 {
			sections.WriteString("\n")
		}
	}
	return sections.String()
}

// IdentitiesFromSpecs recovers registered identities from stored wireguard
// node specs so a pool can be extended without the original profile text.
func IdentitiesFromSpecs(specs []parser.NodeSpec) ([]Identity, error) {
	var identities []Identity
	for _, spec := range specs {
		var obj struct {
			Address    []string `json:"address"`
			PrivateKey string   `json:"private_key"`
			Peers      []struct {
				PublicKey string `json:"public_key"`
				Reserved  []byte `json:"reserved"`
				Address   string `json:"address"`
				Port      int    `json:"port"`
			} `json:"peers"`
		}
		if err := json.Unmarshal(spec.Outbound, &obj); err != nil {
			return nil, fmt.Errorf("stored node %q is not a wireguard endpoint: %w", spec.Name, err)
		}
		if obj.PrivateKey == "" || len(obj.Peers) == 0 || len(obj.Peers[0].Reserved) == 0 || len(obj.Address) == 0 {
			return nil, fmt.Errorf("stored node %q is missing WARP key material", spec.Name)
		}
		identity := Identity{PrivateKey: obj.PrivateKey, PeerKey: obj.Peers[0].PublicKey, Reserved: obj.Peers[0].Reserved}
		for _, address := range obj.Address {
			switch {
			case strings.Contains(address, ":"):
				identity.Address6 = strings.TrimSuffix(address, "/128")
			default:
				identity.Address4 = strings.TrimSuffix(address, "/32")
			}
		}
		identities = append(identities, identity)
	}
	return identities, nil
}
