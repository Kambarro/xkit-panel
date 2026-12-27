package nodesapi

import (
	"context"
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// One fixed destination, no listener, no changes to sshd or authorized_keys.
// TLS is terminated by the panel, so neither the token nor message plaintext
// is given to the remote command. Exit on EOF or a stalled peer.
const telegramStream = `import os, select, socket
with socket.create_connection(('api.telegram.org',443),timeout=8) as s:
    s.settimeout(45)
    while True:
        ready,_,_=select.select([0,s],[],[],90)
        if not ready: break
        if 0 in ready:
            data=os.read(0,65536)
            if not data: break
            s.sendall(data)
        if s in ready:
            data=s.recv(65536)
            if not data: break
            while data: data=data[os.write(1,data):]`

// TelegramConn uses the same pinned SSH identity and start guard as Doctor.
// A socket pair gives net/http deadlines and propagates EOF in both directions.
func (a *API) TelegramConn(ctx context.Context, id, host string, port int) (net.Conn, error) {
	if port < 1 || port > 65535 || (!camoDomainOK(host) && net.ParseIP(host) == nil) || !a.Store.NodeTrafficAllowed(ctx, id, host, port) {
		return nil, errors.New("нода недоступна для Telegram")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	local, remote := os.NewFile(uintptr(pair[0]), "telegram"), os.NewFile(uintptr(pair[1]), "ssh")
	defer local.Close()
	defer remote.Close()
	c, err := net.FileConn(local)
	if err != nil {
		return nil, err
	}
	cmd := nodeCommand(ctx, host, port, "", "python3 -I -c "+ShellQuote(telegramStream))
	cmd.Stdin, cmd.Stdout = remote, remote
	if err = a.startEnabledTarget(ctx, id, host, port, cmd.Start); err != nil {
		c.Close()
		return nil, err
	}
	go func() { _ = cmd.Wait() }()
	return c, nil
}
