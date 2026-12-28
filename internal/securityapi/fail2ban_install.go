package securityapi

import (
	"context"
	_ "embed"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Штатный defaults-debian.conf Ubuntu 26.04 включает секцию DEFAULT.
// Имя файла само по себе не даёт права перекрывать политику владельца.
const fail2banDefaultsPython = `
def stock_defaults(path):
    import configparser
    if path.is_symlink() or not path.is_file():
        return False
    policy = configparser.RawConfigParser()
    policy.read_string(path.read_text())
    if policy.sections() != ['sshd']:
        return False
    if not policy.defaults():
        return dict(policy['sshd']) in ({'enabled':'true'}, {'enabled':'true','backend':'systemd'})
    defaults = {'banaction':'nftables', 'banaction_allports':'nftables[type=allports]'}
    return policy.defaults() == defaults and dict(policy['sshd']) == {
        **defaults, 'enabled':'true', 'backend':'systemd',
        'journalmatch':'_SYSTEMD_UNIT=ssh.service + _COMM=sshd'}
`

//go:embed fail2ban_install.py
var packagePython string

var fail2banInstallPython = fail2banDefaultsPython + packagePython

// EnsureFail2banNFT проверяет nft и ставит отсутствующий пакет только по явному
// запросу. Согласие на ремонт, проверка банов и блокировка — у вызывающего.
func EnsureFail2banNFT(ctx context.Context) error {
	return runFail2banInstall(ctx, "ensure_nft()")
}

func runFail2banInstall(ctx context.Context, call string, args ...string) error {
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", append([]string{"-I", "-c", fail2banInstallPython + "\n" + call}, args...)...)
	cmd.WaitDelay = 250 * time.Millisecond
	if out, err := cmd.CombinedOutput(); err != nil {
		if msg, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "F2B_FAIL: "); ok {
			return fmt.Errorf("%s: %w", msg, err)
		}
		return fmt.Errorf("не удалось проверить или установить зависимости Fail2ban: %w", err)
	}
	return nil
}
