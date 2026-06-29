// Package client provides the HTTP client that talks to the angelcord server
// and the local crypto session that manages guild keys.
package client

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/anthropic/angelcord/internal/crypto"
	"github.com/anthropic/angelcord/internal/protocol"
)

// HTTPClient wraps all REST calls to the angelcord server, with Ed25519
// request signing for authenticated endpoints.
type HTTPClient struct {
	baseURL         string
	http            *http.Client
	identity        *crypto.Identity
	membershipProof string // base64-encoded proof header for guild requests

	// sealedSenderProof is the base64-encoded SealedSenderProof JSON
	// set by the session when a ZK proof is available.
	sealedSenderProof string
}

func NewHTTPClient(baseURL string, identity *crypto.Identity) *HTTPClient {
	return &HTTPClient{
		baseURL:  baseURL,
		http:     &http.Client{Timeout: 10 * time.Second},
		identity: identity,
	}
}

// SetMembershipProof sets the base64-encoded membership proof header
// for guild-scoped requests.
func (c *HTTPClient) SetMembershipProof(proofB64 string) {
	c.membershipProof = proofB64
}

// SetSealedSenderProof sets the base64-encoded sealed sender proof for
// anonymous guild-scoped requests. When set and the request targets a
// guild-scoped endpoint, only X-Sealed-Sender is sent (no identity headers).
func (c *HTTPClient) SetSealedSenderProof(proofB64 string) {
	c.sealedSenderProof = proofB64
}

// ---------------------------------------------------------------------------
// generic helpers
// ---------------------------------------------------------------------------

// isGuildScopedPath returns true for paths that target a specific guild
// (e.g. /api/guilds/{id}/...). The create-guild endpoint (/api/guilds)
// is NOT guild-scoped and always requires identity auth.
func isGuildScopedPath(path string) bool {
	parts := strings.SplitN(path, "/api/guilds/", 2)
	return len(parts) == 2 && parts[1] != ""
}

// doRequest is the shared HTTP helper. For guild-scoped paths, it
// automatically uses sealed sender auth when a proof is available.
// Non-guild paths always use legacy identity auth.
func (c *HTTPClient) doRequest(method, path string, body any, dst any) error {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	var bodyReader io.Reader
	if bodyBytes != nil {
		bodyReader = bytes.NewReader(bodyBytes)
	}

	req, err := http.NewRequest(method, c.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	if c.sealedSenderProof != "" && isGuildScopedPath(path) {
		// Sealed sender: only send the ZK proof, no identity headers.
		req.Header.Set("X-Sealed-Sender", c.sealedSenderProof)
	} else {
		// Legacy auth: send identity + signature + membership proof.
		if c.identity != nil {
			req.Header.Set("X-PubKey", c.identity.PubKeyBase64())
			if method != http.MethodGet {
				sig := c.identity.SignRequest(method, path, bodyBytes)
				req.Header.Set("X-Signature", base64.StdEncoding.EncodeToString(sig))
			}
		}
		if c.membershipProof != "" && isGuildScopedPath(path) {
			req.Header.Set("X-Membership-Proof", c.membershipProof)
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode >= 400 {
		var errResp protocol.ErrorResponse
		if json.Unmarshal(respBytes, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("server: %s", errResp.Error)
		}
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, string(respBytes))
	}

	if dst != nil {
		return json.Unmarshal(respBytes, dst)
	}
	return nil
}

func (c *HTTPClient) doJSON(method, path string, body any, dst any) error {
	return c.doRequest(method, path, body, dst)
}

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

func (c *HTTPClient) RegisterWithCommitment(name, pubKey, identityCommitment string) (*protocol.User, error) {
	var u protocol.User
	err := c.doJSON("POST", "/api/register", protocol.RegisterRequest{
		Name: name, PubKey: pubKey, IdentityCommitment: identityCommitment,
	}, &u)
	return &u, err
}

func (c *HTTPClient) ListUsers() ([]protocol.User, error) {
	var users []protocol.User
	err := c.doJSON("GET", "/api/users", nil, &users)
	return users, err
}

// ---------------------------------------------------------------------------
// Guilds
// ---------------------------------------------------------------------------

func (c *HTTPClient) CreateGuild(name string) (*protocol.GuildResponse, error) {
	var g protocol.GuildResponse
	err := c.doJSON("POST", "/api/guilds", protocol.CreateGuildRequest{Name: name}, &g)
	return &g, err
}

func (c *HTTPClient) GetGuild(id string) (*protocol.GuildResponse, error) {
	var g protocol.GuildResponse
	err := c.doJSON("GET", "/api/guilds/"+id, nil, &g)
	return &g, err
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

func (c *HTTPClient) SendMessage(guildID string, req protocol.SendMessageRequest) (*protocol.MessageEnvelope, error) {
	var env protocol.MessageEnvelope
	err := c.doJSON("POST", "/api/guilds/"+guildID+"/messages", req, &env)
	return &env, err
}

func (c *HTTPClient) GetMessages(guildID string, after time.Time) ([]protocol.MessageEnvelope, error) {
	path := "/api/guilds/" + guildID + "/messages"
	if !after.IsZero() {
		path += "?after=" + url.QueryEscape(after.Format(time.RFC3339Nano))
	}
	var msgs []protocol.MessageEnvelope
	err := c.doJSON("GET", path, nil, &msgs)
	return msgs, err
}

// ---------------------------------------------------------------------------
// User Guilds Blob
// ---------------------------------------------------------------------------

func (c *HTTPClient) PutGuildsBlob(encryptedBlobB64 string) error {
	return c.doJSON("PUT", "/api/me/guilds-blob", map[string]string{
		"encrypted_blob_b64": encryptedBlobB64,
	}, nil)
}

func (c *HTTPClient) GetGuildsBlob() (string, error) {
	var resp struct {
		EncryptedBlobB64 string `json:"encrypted_blob_b64"`
	}
	err := c.doJSON("GET", "/api/me/guilds-blob", nil, &resp)
	return resp.EncryptedBlobB64, err
}

// ---------------------------------------------------------------------------
// Encrypted State (Phase 2+)
// ---------------------------------------------------------------------------

func (c *HTTPClient) UpdateState(guildID string, req protocol.UpdateStateRequest) error {
	return c.doJSON("POST", "/api/guilds/"+guildID+"/state", req, nil)
}

func (c *HTTPClient) GetState(guildID string) (*protocol.GuildStateResponse, error) {
	var resp protocol.GuildStateResponse
	err := c.doJSON("GET", "/api/guilds/"+guildID+"/state", nil, &resp)
	return &resp, err
}

func (c *HTTPClient) GetKeysV2(guildID, recipientHash string) ([]protocol.SealedKeyV2, error) {
	path := "/api/guilds/" + guildID + "/keys-v2?hash=" + recipientHash
	var resp struct {
		Keys []protocol.SealedKeyV2 `json:"keys"`
	}
	err := c.doJSON("GET", path, nil, &resp)
	return resp.Keys, err
}
