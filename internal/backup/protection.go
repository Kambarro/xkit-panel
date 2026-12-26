package backup

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"filippo.io/age"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	maxArchive  = 128 << 20
	payloadName = "backup.encrypted"
	magic       = "XKIT-AGE-1\n"
	locked      = "protected:"
)

var (
	ErrPassword = errors.New("нужен пароль резервной копии")
	ErrUnlock   = errors.New("неверный пароль или повреждённая копия")
	errPolicy   = errors.New("повреждены параметры защиты копий: повторно задайте пароль")
	// Bound memory used by concurrent password operations on small servers.
	passwordSlot = make(chan struct{}, 1)
)

// Only the recipient and the password-encrypted age identity persist. A fresh
// identity on every rotation keeps previous archives independent.
func newProtection(password string) (string, error) {
	if len(password) > 1024 || !utf8.ValidString(password) || strings.TrimSpace(password) == "" || strings.ContainsAny(password, "\r\n\x00") {
		return "", errors.New("нужен непустой пароль в одну строку (до 1024 байт)")
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", err
	}
	recipient, err := age.NewScryptRecipient(password)
	if err != nil {
		return "", err
	}
	recipient.SetWorkFactor(17)
	passwordSlot <- struct{}{}
	defer func() { <-passwordSlot }()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return "", err
	}
	if _, err = io.WriteString(w, id.String()); err != nil {
		return "", err
	}
	if err = w.Close(); err != nil {
		return "", err
	}
	v := id.Recipient().String() + ":" + base64.StdEncoding.EncodeToString(buf.Bytes())
	hash := sha256.Sum256([]byte(v))
	return hex.EncodeToString(hash[:]) + ":" + v, nil
}

func parseProtection(v string) (*age.X25519Recipient, []byte, error) {
	check, val, ok := strings.Cut(v, ":")
	hash := sha256.Sum256([]byte(val))
	if !ok || len(v) > 4096 || check != hex.EncodeToString(hash[:]) {
		return nil, nil, errPolicy
	}
	pub, wrapped, _ := strings.Cut(val, ":")
	rec, err := age.ParseX25519Recipient(pub)
	if err != nil {
		return nil, nil, errPolicy
	}
	data, err := base64.StdEncoding.DecodeString(wrapped)
	if err != nil || len(data) == 0 {
		return nil, nil, errPolicy
	}
	return rec, data, nil
}

// A tar member needs a size up front. Spool only ciphertext here. The payload
// contains a bounded password-protected age identity followed by an age file.
func seal(src *os.File, dst *os.File, policy string) error {
	rec, key, err := parseProtection(policy)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "xkit-seal-*")
	if err != nil {
		return err
	}
	defer tmp.Close()
	defer os.Remove(tmp.Name())
	if _, err = fmt.Fprintln(tmp, magic+base64.StdEncoding.EncodeToString(key)); err != nil {
		return err
	}
	enc, err := age.Encrypt(tmp, rec)
	if err != nil {
		return err
	}
	if _, err = src.Seek(0, 0); err != nil {
		return err
	}
	if _, err = io.Copy(enc, src); err != nil {
		return err
	}
	if err = enc.Close(); err != nil {
		return err
	}
	size, err := tmp.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	if _, err = tmp.Seek(0, 0); err != nil {
		return err
	}
	gz := gzip.NewWriter(dst)
	tw := tar.NewWriter(gz)
	for _, entry := range []struct {
		name string
		size int64
		r    io.Reader
	}{{"RESTORE.txt", int64(len(restoreDoc)), strings.NewReader(restoreDoc)}, {payloadName, size, tmp}} {
		if err = tw.WriteHeader(&tar.Header{Name: entry.name, Size: entry.size, Mode: 0600}); err != nil {
			return err
		}
		if _, err = io.Copy(tw, entry.r); err != nil {
			return err
		}
	}
	if err = tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}

// Unlock recognizes the envelope by contents. Plain archives are returned
// unchanged (nil handle); encrypted ones never leave a named plaintext file.
func Unlock(path, password string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return unlockReader(f, password)
}

func unlockReader(f io.Reader, password string) (*os.File, error) {
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	h, err := tr.Next()
	if err != nil {
		return nil, err
	}
	if h.Name != "RESTORE.txt" {
		return nil, nil
	}
	if h.Typeflag != tar.TypeReg || h.Size > 1<<20 {
		return nil, ErrUnlock
	}
	h, err = tr.Next()
	if err != nil {
		return nil, err
	}
	if h.Name != payloadName {
		return nil, nil
	}
	if h.Typeflag != tar.TypeReg || h.Size > maxArchive+1<<20 {
		return nil, ErrUnlock
	}
	if password == "" {
		return nil, ErrPassword
	}
	if len(password) > 1024 {
		return nil, ErrUnlock
	}
	rdr := bufio.NewReader(tr)
	mark, err := rdr.ReadSlice('\n')
	if err != nil || string(mark) != magic {
		return nil, ErrUnlock
	}
	line, err := rdr.ReadSlice('\n')
	if err != nil {
		return nil, ErrUnlock
	}
	wrapped, err := base64.StdEncoding.DecodeString(string(line))
	if err != nil {
		return nil, ErrUnlock
	}
	id, err := unlockIdentity(wrapped, password)
	if err != nil {
		return nil, ErrUnlock
	}
	src, err := age.Decrypt(rdr, id)
	if err != nil {
		return nil, ErrUnlock
	}
	out, err := os.CreateTemp("", "xkit-unlock-*")
	if err != nil {
		return nil, err
	}
	if err = os.Remove(out.Name()); err != nil {
		out.Close()
		return nil, err
	}
	n, err := io.Copy(out, io.LimitReader(src, maxArchive+1))
	if err != nil || n == 0 || n > maxArchive {
		out.Close()
		var disk *os.PathError
		if errors.As(err, &disk) || errors.Is(err, io.ErrShortWrite) {
			return nil, err
		}
		return nil, ErrUnlock
	}
	if _, err = tr.Next(); err != io.EOF {
		out.Close()
		return nil, ErrUnlock
	}
	if n, err = io.Copy(io.Discard, io.LimitReader(gz, 1)); err != nil || n != 0 {
		out.Close()
		return nil, ErrUnlock
	}
	if _, err = out.Seek(0, 0); err != nil {
		out.Close()
		return nil, err
	}
	return out, nil
}

func unlockIdentity(wrapped []byte, password string) (*age.X25519Identity, error) {
	passwordSlot <- struct{}{}
	defer func() { <-passwordSlot }()
	cred, err := age.NewScryptIdentity(password)
	if err != nil {
		return nil, err
	}
	cred.SetMaxWorkFactor(17)
	src, err := age.Decrypt(bytes.NewReader(wrapped), cred)
	if err != nil {
		return nil, err
	}
	key, err := io.ReadAll(io.LimitReader(src, 256))
	if err != nil || len(key) >= 256 {
		return nil, ErrUnlock
	}
	defer clear(key)
	return age.ParseX25519Identity(string(key))
}

// The standalone restore worker reads the descriptor before it stops the panel.
func UnlockedPath(f *os.File) string { return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), f.Fd()) }
