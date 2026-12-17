package store

import (
	"database/sql"
	"errors"
	"net/url"

	"golang.org/x/crypto/ssh"
)

// Состав нод берём из самого снимка, а не из меняющейся рабочей БД.
func ValidateSnapshotKey(path string, key []byte) error {
	if len(key) > 0 {
		if _, err := ssh.ParsePrivateKey(key); err != nil {
			return errors.New("node_key: не удалось прочитать SSH-ключ управления нодами")
		}
		return nil
	}
	u := url.URL{Scheme: "file", Path: path}
	db, err := sql.Open("sqlite", u.String()+"?mode=ro&immutable=1")
	if err != nil {
		return err
	}
	defer db.Close()
	var hasNodes bool
	if err = db.QueryRow(`SELECT EXISTS(SELECT 1 FROM nodes)`).Scan(&hasNodes); err != nil {
		return err
	}
	if hasNodes {
		return errors.New("архив с нодами требует SSH-ключ node_key")
	}
	return nil
}
