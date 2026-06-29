package guild

import (
	"database/sql"
	"fmt"

	"github.com/google/uuid"
)

// SQLiteGuildState implements the GuildState interface using SQLite.
type SQLiteGuildState struct {
	db *sql.DB
}

func NewSQLiteGuildState(db *sql.DB) *SQLiteGuildState {
	return &SQLiteGuildState{db: db}
}

func (s *SQLiteGuildState) CreateGuild(name, ownerPubKey string) (string, error) {
	id := uuid.New().String()
	_, err := s.db.Exec(`INSERT INTO guilds (id, name, owner_pub) VALUES (?, ?, ?)`, id, name, ownerPubKey)
	if err != nil {
		return "", err
	}
	return id, nil
}

func (s *SQLiteGuildState) GetGuild(id string) (*GuildInfo, error) {
	row := s.db.QueryRow(`SELECT id, name, owner_pub FROM guilds WHERE id = ?`, id)
	var g GuildInfo
	if err := row.Scan(&g.ID, &g.Name, &g.OwnerPubKey); err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("guild %s not found", id)
		}
		return nil, err
	}
	return &g, nil
}

func (s *SQLiteGuildState) SetMemberRoot(guildID string, root []byte, epoch int) error {
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO guild_roots (guild_id, member_root, epoch) VALUES (?, ?, ?)`,
		guildID, root, epoch)
	return err
}

func (s *SQLiteGuildState) GetMemberRoot(guildID string) ([]byte, int, error) {
	var root []byte
	var epoch int
	err := s.db.QueryRow(
		`SELECT member_root, epoch FROM guild_roots WHERE guild_id = ?`, guildID).Scan(&root, &epoch)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	return root, epoch, nil
}
