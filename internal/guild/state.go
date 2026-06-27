// Package guild defines the GuildState interface that abstracts guild
// governance data. The PoC uses an in-memory implementation; future versions
// swap in a Solana on-chain implementation with zero changes to the relay.
package guild

// GuildInfo holds the metadata for a guild as returned by GuildState.
type GuildInfo struct {
	ID          string
	Name        string
	OwnerPubKey string
}

// GuildState is the interface for guild governance data.
// Members are tracked solely via the Poseidon Merkle root — the server
// cannot enumerate guild members.
type GuildState interface {
	CreateGuild(name, ownerPubKey string) (guildID string, err error)
	GetGuild(id string) (*GuildInfo, error)
	SetMemberRoot(guildID string, root []byte, epoch int) error
	GetMemberRoot(guildID string) (root []byte, epoch int, err error)
}

// GuildRoot holds the Poseidon Merkle root and epoch for a guild.
type GuildRoot struct {
	GuildID string
	Root    []byte // 32 bytes
	Epoch   int
}
