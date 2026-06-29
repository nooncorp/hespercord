package guild

import (
	"fmt"
	"sync"

	"github.com/google/uuid"
)

type memGuild struct {
	ID          string
	Name        string
	OwnerPubKey string
	memberRoot  []byte // 32-byte Poseidon Merkle root (nil if not set)
	epoch       int
}

// MemoryGuildState is the in-memory PoC implementation of GuildState.
type MemoryGuildState struct {
	mu     sync.RWMutex
	guilds map[string]*memGuild
}

func NewMemoryGuildState() *MemoryGuildState {
	return &MemoryGuildState{guilds: make(map[string]*memGuild)}
}

func (m *MemoryGuildState) CreateGuild(name, ownerPubKey string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id := uuid.New().String()
	g := &memGuild{
		ID:          id,
		Name:        name,
		OwnerPubKey: ownerPubKey,
	}
	m.guilds[id] = g
	return id, nil
}

func (m *MemoryGuildState) GetGuild(id string) (*GuildInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.guilds[id]
	if !ok {
		return nil, fmt.Errorf("guild %s not found", id)
	}
	return &GuildInfo{
		ID:          g.ID,
		Name:        g.Name,
		OwnerPubKey: g.OwnerPubKey,
	}, nil
}

func (m *MemoryGuildState) SetMemberRoot(guildID string, root []byte, epoch int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.guilds[guildID]
	if !ok {
		return fmt.Errorf("guild %s not found", guildID)
	}
	g.memberRoot = make([]byte, len(root))
	copy(g.memberRoot, root)
	g.epoch = epoch
	return nil
}

func (m *MemoryGuildState) GetMemberRoot(guildID string) ([]byte, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.guilds[guildID]
	if !ok {
		return nil, 0, fmt.Errorf("guild %s not found", guildID)
	}
	if g.memberRoot == nil {
		return nil, 0, nil
	}
	root := make([]byte, len(g.memberRoot))
	copy(root, g.memberRoot)
	return root, g.epoch, nil
}
