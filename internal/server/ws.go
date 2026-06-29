package server

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"sync"

	"github.com/anthropic/angelcord/internal/guild"
	"github.com/anthropic/angelcord/internal/merkle"
	"github.com/anthropic/angelcord/internal/protocol"
	"github.com/anthropic/angelcord/internal/zkverify"
	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

// WSHub manages WebSocket connections and broadcasts.
type WSHub struct {
	mu      sync.RWMutex
	clients map[*WSClient]bool
	gs      guild.GuildState // for membership verification (may be nil)
}

type guildSub struct {
	epoch int // epoch of the proof used for this subscription (-1 = legacy)
}

type WSClient struct {
	hub    *WSHub
	conn   *websocket.Conn
	pubKey string
	guilds map[string]*guildSub
	sendCh chan []byte
}

type WSMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
	GuildID string          `json:"guild_id,omitempty"`
	From    string          `json:"from,omitempty"`
	Proof   string          `json:"proof,omitempty"` // base64-encoded membership proof
}

func NewWSHub() *WSHub {
	return &WSHub{
		clients: make(map[*WSClient]bool),
	}
}

// SetGuildState sets the guild state used for membership verification
// on subscribe. If nil, subscriptions are allowed without verification
// (backward compatible).
func (h *WSHub) SetGuildState(gs guild.GuildState) {
	h.gs = gs
}

func (h *WSHub) HandleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.Printf("ws upgrade: %v", err)
		return
	}

	pubKey := ""
	if claims, ok := getJWTClaims(r); ok {
		pubKey, _ = claims["pub_key"].(string)
	}

	client := &WSClient{
		hub:    h,
		conn:   conn,
		pubKey: pubKey,
		guilds: make(map[string]*guildSub),
		sendCh: make(chan []byte, 256),
	}

	h.mu.Lock()
	h.clients[client] = true
	h.mu.Unlock()

	go client.writePump()
	go client.readPump()
}

func (c *WSClient) readPump() {
	defer func() {
		c.hub.mu.Lock()
		delete(c.hub.clients, c)
		c.hub.mu.Unlock()
		c.conn.Close()
	}()
	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			break
		}
		var msg WSMessage
		if err := json.Unmarshal(message, &msg); err != nil {
			continue
		}
		switch msg.Type {
		case "subscribe":
			if msg.GuildID == "" {
				continue
			}
			sub := c.hub.verifySubscribe(msg.GuildID, c.pubKey, msg.Proof)
			if sub != nil {
				c.guilds[msg.GuildID] = sub
			}
		case "unsubscribe":
			delete(c.guilds, msg.GuildID)
		}
	}
}

// verifySubscribe checks membership for a WS subscribe request.
// Tries sealed sender proof first, then falls back to commitment-based
// membership proof.
func (h *WSHub) verifySubscribe(guildID, pubKey, proofB64 string) *guildSub {
	// No guild state configured — allow all (backward compatible).
	if h.gs == nil {
		return &guildSub{epoch: -1}
	}

	if proofB64 == "" {
		return nil
	}

	proofJSON, err := base64.StdEncoding.DecodeString(proofB64)
	if err != nil {
		return nil
	}

	rootBytes, epoch, err := h.gs.GetMemberRoot(guildID)
	if err != nil || rootBytes == nil {
		return nil
	}

	// Try sealed sender proof (has "proof" field with "pi_a").
	var ssp protocol.SealedSenderProof
	if jsonErr := json.Unmarshal(proofJSON, &ssp); jsonErr == nil && ssp.Proof != nil {
		if zkverify.IsReady() && ssp.GuildID == guildID &&
			(ssp.Epoch == epoch || ssp.Epoch == epoch-1) &&
			len(ssp.PublicSignals) >= 4 {
			// SECURITY: Verify the Merkle root from the cryptographically verified
			// public signals matches the guild's stored root. Without this check,
			// a proof valid for Guild X could be replayed to subscribe to Guild Y.
			storedRoot := merkle.RootFromBytes(rootBytes)
			rootFromSignal := new(big.Int)
			rootFromSignal.SetString(ssp.PublicSignals[1], 10)
			if rootFromSignal.Cmp(storedRoot) != 0 {
				return nil
			}

			// Verify the guild ID from public signals matches the requested guild.
			guildIdFE := merkle.BytesToFieldElement([]byte(guildID))
			guildIdFromSignal := new(big.Int)
			guildIdFromSignal.SetString(ssp.PublicSignals[2], 10)
			if guildIdFromSignal.Cmp(guildIdFE) != 0 {
				return nil
			}

			if err := zkverify.VerifyProof(ssp.Proof, ssp.PublicSignals); err == nil {
				return &guildSub{epoch: epoch}
			}
		}
		return nil
	}

	// Commitment-based membership proof.
	var proof merkle.MembershipProof
	if err := json.Unmarshal(proofJSON, &proof); err != nil {
		return nil
	}
	if proof.MemberPub != pubKey || proof.GuildID != guildID {
		return nil
	}
	if proof.Epoch != epoch {
		return nil
	}
	root := merkle.RootFromBytes(rootBytes)
	ok, err := merkle.Verify(&proof, root)
	if err != nil || !ok {
		return nil
	}
	return &guildSub{epoch: epoch}
}

func (c *WSClient) writePump() {
	defer c.conn.Close()
	for msg := range c.sendCh {
		if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
			break
		}
	}
}

// BroadcastGuildMessage sends a message to all clients subscribed to a guild.
func (h *WSHub) BroadcastGuildMessage(guildID string, payload any) {
	data, err := json.Marshal(map[string]any{
		"type":     "guild_message",
		"guild_id": guildID,
		"envelope": payload,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.guilds[guildID] != nil {
			select {
			case client.sendCh <- data:
			default:
			}
		}
	}
}

// BroadcastDM sends a DM to the recipient's WebSocket connection.
func (h *WSHub) BroadcastDM(recipientPub string, payload any) {
	data, err := json.Marshal(map[string]any{
		"type":    "dm_message",
		"message": payload,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.pubKey == recipientPub {
			select {
			case client.sendCh <- data:
			default:
			}
		}
	}
}

// BroadcastToUser sends a message directly to a specific user by pubkey.
func (h *WSHub) BroadcastToUser(pubKey string, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.pubKey == pubKey {
			select {
			case client.sendCh <- data:
			default:
			}
		}
	}
}

// BroadcastEpochChanged notifies guild subscribers that the Merkle root has
// been updated. Clients should re-fetch the state blob and rebuild proofs.
func (h *WSHub) BroadcastEpochChanged(guildID string, newEpoch int) {
	data, err := json.Marshal(map[string]any{
		"type":      "epoch_changed",
		"guild_id":  guildID,
		"new_epoch": newEpoch,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.guilds[guildID] != nil {
			select {
			case client.sendCh <- data:
			default:
			}
		}
	}
}

// BroadcastMemberEvent sends member join/leave events to guild subscribers.
func (h *WSHub) BroadcastMemberEvent(guildID, eventType, pubKey string) {
	data, err := json.Marshal(map[string]any{
		"type":     eventType,
		"guild_id": guildID,
		"pub_key":  pubKey,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for client := range h.clients {
		if client.guilds[guildID] != nil {
			select {
			case client.sendCh <- data:
			default:
			}
		}
	}
}
